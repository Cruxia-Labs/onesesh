//! The supervisor can issue each role once. Reads and collection bind the installed
//! release to the original marker observation, even after its send window closes.
use super::*;
use lab_core::olmo_setup::{
    bound_workspace as workspace, marker_observation as marker, volume_markers,
};

pub(super) fn handoff(c: &Envelope, receipt: &Receipt) -> Value {
    let r = &c.payload["release"];
    let role = c.payload["role"]
        .as_str()
        .expect("validated workspace role");
    let request = &r["cpu"][role];
    json!({
        "schema":"olmo-bound-workspace-handoff/1","generation":r["generation"],"role":role,
        "release_sha256":receipt.outcome["release_sha256"],"consumption_command_id":receipt.command_id,
        "consumption_request_sha256":receipt.request_hash,"consumption_sequence":receipt.sequence,"consumption_head":receipt.head,
        "predecessor_sequence":r["predecessor_sequence"],"predecessor_command_id":r["predecessor_command_id"],
        "predecessor_head":r["predecessor_head"],"predecessor_request_sha256":r["predecessor_request_sha256"],
        "predecessor_observation_sha256":r["predecessor_observation_sha256"],
        "input_sha256":r["cpu"]["input_sha256"],"request_sha256":request["request_sha256"],
        "guest_sha256":request["guest_sha256"],"request_bytes":request["request_bytes"],
        "marker_sha256s":r["marker_sha256s"],"marker_selection_sha256":r["marker_selection_sha256"],
        "valid_until_unix_seconds":r["valid_until_unix_seconds"],"maximum_provider_starts":1,
        "reservation_nano_usd":core::CPU_EACH
    })
}

fn conflict() -> LabError {
    LabError::Conflict(
        "workspace differs from its enrolled release, source observation or owning receipt".into(),
    )
}

impl Store {
    fn checked_workspace_source(
        &self,
        release: &workspace::Release,
    ) -> Result<core::Data, LabError> {
        release.validate()?;
        let d = core::current(&SqlReader(&self.connection))?.ok_or_else(conflict)?;
        workspace::prior(&d, release)?;
        let release_sha = release.sha256()?;
        let source = d.marker_observation.as_ref().ok_or_else(conflict)?;
        self.marker_observation_source(&source.release, &d)?;
        let (issued, issue) = self.marker_predecessor_event(
            &release.generation,
            marker::CONSUME_ID,
            marker::CONSUME,
        )?;
        let (observed, result) = self.marker_predecessor_event(
            &release.generation,
            marker::OBSERVE_ID,
            marker::OBSERVE,
        )?;
        let claim: marker::Consume =
            serde_json::from_value(issue.command.payload).map_err(storage)?;
        let original: volume_markers::Observation =
            serde_json::from_value(result.command.payload).map_err(storage)?;
        if release.predecessor_sequence != observed.sequence
            || release.predecessor_head != observed.head
            || release.predecessor_command_id != observed.command_id
            || release.predecessor_request_sha256 != observed.request_hash
            || claim.release != source.release
            || claim.role != marker::ROLE
            || claim.request_sha256 != source.release.request_sha256
            || original.role != marker::ROLE
            || original.consumption_command_id != issued.command_id
            || original.consumption_request_sha256 != issued.request_hash
            || source.action.consumption_request_sha256 != issued.request_hash
            || source.action.consumption_head.as_ref() != Some(&issued.head)
            || issued.sequence >= observed.sequence
            || lab_core::reserved_paid::digest(&original.original)?
                != release.predecessor_observation_sha256
            || source.action.terminal.as_ref() != Some(&observed.outcome["terminal"])
            || marker::bound_terminal(&source.release, &original, &issued.head)?
                != observed.outcome["terminal"]
            || d.bound_workspaces
                .iter()
                .any(|(k, s)| s.release != *release || &release_sha != k)
        {
            return Err(conflict());
        }
        Ok(d)
    }

    pub fn supervised_olmo_bound_workspace(
        &mut self,
        c: &Envelope,
        release: &workspace::Release,
    ) -> Result<Response, LabError> {
        validate_envelope(c)?;
        workspace::validate(c)?;
        let d = self.checked_workspace_source(release)?;
        let sha = release.sha256()?;
        if c.command_type == workspace::CONSUME {
            let claim: workspace::Consume =
                serde_json::from_value(c.payload.clone()).map_err(storage)?;
            if claim.release != *release {
                return Err(conflict());
            }
        } else {
            let role = c.payload["role"].as_str().ok_or_else(conflict)?;
            let (owner, event) = self.marker_predecessor_event(
                &release.generation,
                &workspace::id(&sha, role, "consume"),
                workspace::CONSUME,
            )?;
            let claim: workspace::Consume =
                serde_json::from_value(event.command.payload).map_err(storage)?;
            let a = d
                .bound_workspaces
                .get(&sha)
                .and_then(|e| e.actions.get(role))
                .ok_or_else(conflict)?;
            if claim.release != *release
                || claim.role != role
                || claim.request_sha256 != release.request(role)?.request_sha256
                || c.payload["consumption_command_id"] != owner.command_id
                || c.payload["consumption_request_sha256"] != owner.request_hash
                || a.consumption_request_sha256 != owner.request_hash
                || a.consumption_head
                    .as_ref()
                    .is_some_and(|h| h != &owner.head)
                || owner.outcome["release_sha256"] != sha
                || (c.command_type == workspace::OBSERVE
                    && c.payload["original"]["consumption_head"] != owner.head)
            {
                return Err(conflict());
            }
        }
        self.commit_olmo_setup(c)
    }

    pub fn olmo_bound_workspace_progress(
        &self,
        release: &workspace::Release,
    ) -> Result<Value, LabError> {
        let d = self.checked_workspace_source(release)?;
        let sha = release.sha256()?;
        let info = self.info()?;
        let lab_paused = self
            .entity("lab:control")?
            .and_then(|x| x.data["paused"].as_bool())
            .ok_or_else(|| storage("missing lab pause"))?;
        let enrollment = d.bound_workspaces.get(&sha);
        let mut actions = Vec::new();
        for role in workspace::ROLES {
            let action = enrollment.and_then(|e| e.actions.get(role));
            let issued = self.receipt(&workspace::id(&sha, role, "consume"))?;
            let observed = self.receipt(&workspace::id(&sha, role, "observed"))?;
            let terminal = action.and_then(|a| a.terminal.as_ref());
            if action.is_some() != issued.is_some()
                || terminal.is_some() != observed.is_some()
                || action.zip(issued.as_ref()).is_some_and(|(a, r)| {
                    a.consumption_request_sha256 != r.request_hash
                        || a.consumption_head.as_ref().is_some_and(|h| h != &r.head)
                        || r.outcome["role"] != role
                        || r.outcome["release_sha256"] != sha
                })
                || terminal.zip(observed.as_ref()).is_some_and(|(t, r)| {
                    *t != r.outcome["terminal"] || r.outcome["release_sha256"] != sha
                })
            {
                return Err(conflict());
            }
            let contribution = action
                .map(|a| lab_accounting::execution_contribution(&a.ledger))
                .transpose()
                .map_err(storage)?;
            let state = match (terminal, action) {
                (Some(t), _) if t["success"] == true => "verified",
                (Some(_), _) => "failed",
                (_, Some(a)) if a.uncertain => "uncertain",
                (_, Some(_)) => "consumed",
                _ => "unconsumed",
            };
            actions.push(json!({"role":role,"state":state,"consumption_head":issued.as_ref().map(|r|&r.head),
                "consumption_request_sha256":issued.as_ref().map(|r|&r.request_hash),"observation_head":observed.as_ref().map(|r|&r.head),
                "verified_observation_sha256":action.and_then(|a|a.verified_observation_sha256.as_ref()),"terminal":terminal,
                "held_nano_usd":contribution.as_ref().map_or(0,|v|v.reserved_nano_usd.get()).to_string(),
                "settled_nano_usd":contribution.as_ref().map_or(0,|v|v.spent_nano_usd.get()).to_string()}));
        }
        Ok(
            json!({"schema":"olmo-bound-workspace-progress/1","release_sha256":sha,"generation":info.generation,
            "head":info.head,"sequence":info.sequence,"lab_paused":lab_paused,"predecessor_sequence":release.predecessor_sequence,
            "predecessor_head":release.predecessor_head,"predecessor_observation_sha256":release.predecessor_observation_sha256,
            "maximum_new_reservation_nano_usd":2*core::CPU_EACH,"actions":actions}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        marker_observation::tests as predecessor,
        tests::{cmd, reserve},
    };
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fixture(cap: i64) -> (tempfile::TempDir, Store, workspace::Release, Value) {
        let (dir, mut db, diagnostic) = predecessor::fixture(cap);
        let issued = db
            .supervised_olmo_marker_observation(&predecessor::claim(&db, &diagnostic), &diagnostic)
            .unwrap()
            .receipt;
        let mut original: Value = serde_json::from_str(include_str!(
            "../../lab-core/tests/fixtures/olmo_marker_metadata_collected_failure_v1.json"
        ))
        .unwrap();
        // This generated SDK delta reports both enrolled roles as regular 0666.
        let delta: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_marker_metadata_generated_0666_delta.json"
        ))
        .unwrap();
        original
            .as_object_mut()
            .unwrap()
            .extend(delta.as_object().unwrap().clone());
        original["consumption_head"] = json!(issued.head);
        let result = cmd(
            &db,
            marker::OBSERVE_ID,
            marker::OBSERVE,
            json!({"role":marker::ROLE,"original":original,
            "consumption_command_id":issued.command_id,"consumption_request_sha256":issued.request_hash}),
            &[core::KEY],
        );
        let observed = db
            .supervised_olmo_marker_observation(&result, &diagnostic)
            .unwrap()
            .receipt;
        assert_eq!(observed.sequence, 1422);
        assert_eq!(
            observed.outcome["terminal"]["measurement_status"],
            "both_roles_observed"
        );
        let frames: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_bound_workspace_generated_v2.json"
        ))
        .unwrap();
        let request = |role: &str| volume_markers::CpuRequest {
            request_sha256: frames[role]["request_sha256"].as_str().unwrap().into(),
            guest_sha256: frames[role]["guest_sha256"].as_str().unwrap().into(),
            request_bytes: frames[role]["create_proof"]["request_hex"]
                .as_str()
                .unwrap()
                .len()
                / 2,
        };
        let release = workspace::Release {
            schema: "olmo-public-workspace-release/2".into(),
            generation: diagnostic.generation,
            budget_approval_sha256: diagnostic.budget_approval_sha256,
            marker_selection_sha256: diagnostic.marker_selection_sha256,
            marker_sha256s: diagnostic.marker_sha256s,
            predecessor_sequence: observed.sequence,
            predecessor_head: observed.head,
            predecessor_command_id: observed.command_id,
            predecessor_request_sha256: observed.request_hash,
            predecessor_observation_sha256: lab_core::reserved_paid::digest(&original).unwrap(),
            valid_from_unix_seconds: diagnostic.valid_from_unix_seconds,
            valid_until_unix_seconds: diagnostic.valid_until_unix_seconds,
            cpu: volume_markers::CpuRelease {
                sender_sha256: "c".repeat(64),
                input_sha256: frames["prepare"]["input_sha256"].as_str().unwrap().into(),
                prepare: request("prepare"),
                verify: request("verify"),
            },
        };
        release.validate().unwrap();
        assert!(release.validate_production().is_err());
        (dir, db, release, frames)
    }

    fn issue(db: &Store, release: &workspace::Release, role: &str) -> Envelope {
        cmd(
            db,
            &workspace::id(&release.sha256().unwrap(), role, "consume"),
            workspace::CONSUME,
            json!({"role":role,"release":release,"request_sha256":release.request(role).unwrap().request_sha256}),
            &[core::KEY, "budget:legacy", "lab:control"],
        )
    }

    fn collect(
        db: &Store,
        release: &workspace::Release,
        role: &str,
        receipt: &Receipt,
        mut original: Value,
    ) -> Envelope {
        original["consumption_head"] = json!(receipt.head);
        cmd(
            db,
            &workspace::id(&release.sha256().unwrap(), role, "observed"),
            workspace::OBSERVE,
            json!({"role":role,"consumption_command_id":receipt.command_id,"consumption_request_sha256":receipt.request_hash,
            "original":original}),
            &[core::KEY],
        )
    }

    #[test]
    fn bound_workspace_preserves_predecessors_and_verifies_two_owned_jobs_once() {
        let (_dir, mut db, release, frames) = fixture(30_000_000_000);
        let cut = db.info().unwrap();
        let before = db.olmo_setup_progress().unwrap()["setup"].clone();
        assert_eq!(before["verified_steps"], 4);
        assert_eq!(before["total_steps"], 6);
        let initial = reserve(&db);
        let view = db.olmo_bound_workspace_progress(&release).unwrap();
        assert_eq!(view["actions"][0]["state"], "unconsumed");
        assert_eq!(view["actions"][1]["state"], "unconsumed");
        assert_eq!(db.info().unwrap(), cut);
        assert!(db
            .supervised_olmo_bound_workspace(&issue(&db, &release, "verify"), &release)
            .is_err());
        let sha = release.sha256().unwrap();
        for (index, role) in workspace::ROLES.into_iter().enumerate() {
            let c = issue(&db, &release, role);
            assert!(db.supervised_olmo_setup(&c).is_err());
            let response = db.supervised_olmo_bound_workspace(&c, &release).unwrap();
            let ticket = response.fresh_handoff.unwrap();
            assert_eq!(ticket["release_sha256"], sha);
            assert_eq!(
                ticket["request_bytes"],
                release.request(role).unwrap().request_bytes
            );
            assert_eq!(ticket["maximum_provider_starts"], 1);
            assert_eq!(ticket["marker_sha256s"], json!(release.marker_sha256s));
            let owner = response.receipt;
            let duplicate = db.supervised_olmo_bound_workspace(&c, &release).unwrap();
            assert_eq!(duplicate.receipt, owner);
            assert!(duplicate.fresh_handoff.is_none());
            let mut foreign = release.clone();
            foreign.cpu.sender_sha256 = "0".repeat(64);
            assert!(db.olmo_bound_workspace_progress(&foreign).is_err());
            let obs = collect(&db, &release, role, &owner, frames[role].clone());
            assert!(db.supervised_olmo_bound_workspace(&obs, &foreign).is_err());
            let other = if role == "prepare" {
                "verify"
            } else {
                "prepare"
            };
            assert!(db
                .supervised_olmo_bound_workspace(
                    &collect(&db, &release, role, &owner, frames[other].clone()),
                    &release
                )
                .is_err());
            let stage_head = db.info().unwrap();
            let mut wrong = obs.clone();
            wrong.payload["original"]["consumption_head"] = json!(cut.head);
            assert!(db
                .supervised_olmo_bound_workspace(&wrong, &release)
                .is_err());
            assert_eq!(db.info().unwrap(), stage_head);
            let collected = db.supervised_olmo_bound_workspace(&obs, &release).unwrap();
            assert!(collected.fresh_handoff.is_none());
            assert_eq!(
                db.supervised_olmo_bound_workspace(&obs, &release)
                    .unwrap()
                    .receipt,
                collected.receipt
            );
            let tip = db.info().unwrap();
            #[cfg(target_os = "linux")]
            {
                crate::replacement_storage::replay_bound_workspace_for_test(
                    &db.connection,
                    cut.clone(),
                    &tip,
                    &release,
                )
                .unwrap();
                assert!(crate::replacement_storage::replay_bound_workspace_for_test(
                    &db.connection,
                    cut.clone(),
                    &tip,
                    &foreign
                )
                .is_err());
            }
            let progress = db.olmo_bound_workspace_progress(&release).unwrap();
            assert_eq!(progress["actions"][index]["state"], "verified");
            assert_eq!(
                progress["actions"][index]["observation_head"],
                collected.receipt.head
            );
            assert_eq!(
                progress["actions"][index]["held_nano_usd"],
                core::CPU_EACH.to_string()
            );
            let general = db.olmo_setup_progress().unwrap()["setup"].clone();
            assert_eq!(
                general["steps"][index + 4]["verified_via"],
                "bound_workspace"
            );
            assert_eq!(
                general["verified_steps"].as_u64(),
                before["verified_steps"]
                    .as_u64()
                    .map(|v| v + index as u64 + 1)
            );
            let legacy = before["obligations"].as_array().unwrap();
            assert_eq!(
                &general["obligations"].as_array().unwrap()[..legacy.len()],
                legacy
            );
            assert_eq!(
                general["obligations"][legacy.len() + index]["release_sha256"],
                sha
            );
            assert_eq!(db.info().unwrap(), tip);
            assert_eq!(
                reserve(&db) - initial,
                (index as i128 + 1) * i128::from(core::CPU_EACH)
            );
        }
    }

    #[test]
    fn bound_workspace_collects_an_uncertain_prepare_after_expiry_without_starting_a_verifier() {
        let (_dir, mut db, mut release, frames) = fixture(30_000_000_000);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        release.valid_until_unix_seconds = now + 3;
        let claim = issue(&db, &release, "prepare");
        let paid = db
            .supervised_olmo_bound_workspace(&claim, &release)
            .unwrap()
            .receipt;
        let held = reserve(&db);
        let until = UNIX_EPOCH + std::time::Duration::from_secs(release.valid_until_unix_seconds);
        if let Ok(delta) = until.duration_since(SystemTime::now()) {
            std::thread::sleep(delta);
        }
        let note = cmd(
            &db,
            &workspace::id(&release.sha256().unwrap(), "prepare", "uncertain"),
            workspace::NOTE,
            json!({"role":"prepare","consumption_command_id":paid.command_id,"consumption_request_sha256":paid.request_hash,
                 "reason":"incomplete_observation"}),
            &[core::KEY],
        );
        assert!(db
            .supervised_olmo_bound_workspace(&note, &release)
            .unwrap()
            .fresh_handoff
            .is_none());
        assert_eq!(
            db.olmo_bound_workspace_progress(&release).unwrap()["actions"][0]["state"],
            "uncertain"
        );
        let duplicate = db
            .supervised_olmo_bound_workspace(&claim, &release)
            .unwrap();
        assert_eq!(duplicate.receipt, paid);
        assert!(duplicate.fresh_handoff.is_none());
        let result = collect(&db, &release, "prepare", &paid, frames["prepare"].clone());
        assert!(db
            .supervised_olmo_bound_workspace(&result, &release)
            .unwrap()
            .fresh_handoff
            .is_none());
        assert_eq!(
            db.olmo_bound_workspace_progress(&release).unwrap()["actions"][0]["state"],
            "verified"
        );
        assert!(db
            .supervised_olmo_bound_workspace(&issue(&db, &release, "verify"), &release)
            .is_err());
        assert_eq!(reserve(&db), held);
    }

    #[test]
    fn bound_workspace_checks_original_observation_source_and_allocation_before_reserving() {
        let (_dir, mut db, r, _frames) = fixture(30_000_000_000);
        let before = db.info().unwrap();
        let held = reserve(&db);
        for field in [
            "predecessor_head",
            "predecessor_request_sha256",
            "predecessor_observation_sha256",
            "marker_selection_sha256",
            "budget_approval_sha256",
        ] {
            let mut wrong = serde_json::to_value(&r).unwrap();
            wrong[field] = json!("7".repeat(64));
            let foreign: workspace::Release = serde_json::from_value(wrong).unwrap();
            assert!(
                db.olmo_bound_workspace_progress(&foreign).is_err(),
                "{field}"
            );
            assert!(
                db.supervised_olmo_bound_workspace(&issue(&db, &foreign, "prepare"), &foreign)
                    .is_err(),
                "{field}"
            );
        }
        let mut swapped = r.clone();
        swapped.marker_sha256s.swap(0, 1);
        assert!(db.olmo_bound_workspace_progress(&swapped).is_err());
        let mut expired = r.clone();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        expired.valid_until_unix_seconds = now;
        assert!(db
            .supervised_olmo_bound_workspace(&issue(&db, &expired, "prepare"), &expired)
            .is_err());
        assert_eq!(db.info().unwrap(), before);
        assert_eq!(reserve(&db), held);
        // Exhaust exactly the prior operations' reservations. They must all fit;
        // the extra CPU operation must then fail without taking custody or funds.
        let (_other, mut tight, release, _frames) = fixture(i64::try_from(held).unwrap());
        let head = tight.info().unwrap();
        assert_eq!(reserve(&tight), held);
        assert!(tight
            .supervised_olmo_bound_workspace(&issue(&tight, &release, "prepare"), &release)
            .is_err());
        assert_eq!(tight.info().unwrap(), head);
        assert_eq!(reserve(&tight), held);
    }
    mod olmo_storage_readiness_tests {
        include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/olmo_storage_readiness_tests.rs"));
    }
}
