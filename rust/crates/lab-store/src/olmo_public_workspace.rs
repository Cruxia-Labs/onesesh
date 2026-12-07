//! Scoped supervised CPU handoffs. Duplicate commands return original receipts only.
use super::*;
use lab_core::olmo_setup::{paired_volume as paired, public_workspace as workspace};

pub(super) fn handoff(c: &Envelope, receipt: &Receipt) -> Value {
    let q = &c.payload;
    let role = q["role"].as_str().expect("validated workspace role");
    let r = &q["release"];
    json!({"schema":"olmo-verified-workspace-handoff/2","role":role,"generation":r["generation"],
           "consumption_command_id":receipt.command_id,"consumption_sequence":receipt.sequence,"consumption_head":receipt.head,
           "request_sha256":q["request_sha256"],"guest_sha256":r["cpu"][role]["guest_sha256"],"input_sha256":r["cpu"]["input_sha256"],
           "reservation_nano_usd":core::CPU_EACH,"maximum_provider_starts":1,"valid_until_unix_seconds":r["valid_until_unix_seconds"]})
}

impl Store {
    pub fn supervised_olmo_public_workspace(
        &mut self,
        c: &Envelope,
        r: &workspace::Release,
    ) -> Result<Response, LabError> {
        validate_envelope(c)?;
        workspace::validate(c)?;
        r.validate()?;
        if self.info()?.generation != r.generation
            || self.receipt(paired::OBSERVE_ID)?.is_none_or(|x| {
                x.sequence != 1418
                    || x.head != workspace::ORIGIN
                    || x.request_hash != workspace::ORIGIN_REQUEST
            })
        {
            return Err(LabError::Conflict(
                "different public workspace origin".into(),
            ));
        }
        if c.command_type == workspace::CONSUME {
            let q: workspace::Consume =
                serde_json::from_value(c.payload.clone()).map_err(storage)?;
            if &q.release != r {
                return Err(LabError::Conflict(
                    "different installed workspace release".into(),
                ));
            }
        } else {
            let d = core::current(&SqlReader(&self.connection))?;
            let consume = c.payload["consumption_command_id"]
                .as_str()
                .ok_or_else(|| storage("missing workspace ticket"))?;
            if d.and_then(|v| v.public_workspace)
                .is_none_or(|v| v.release != *r)
                || self.receipt(consume)?.is_none_or(|x| {
                    c.payload["consumption_request_sha256"] != x.request_hash
                        || c.payload["role"] != x.outcome["role"]
                        || (c.command_type == workspace::OBSERVE
                            && c.payload["original"]["consumption_head"] != x.head)
                })
            {
                return Err(LabError::Conflict(
                    "observation differs from original workspace ticket".into(),
                ));
            }
        }
        self.commit_olmo_setup(c)
    }
    pub fn olmo_public_workspace_progress(
        &self,
        r: &workspace::Release,
    ) -> Result<Value, LabError> {
        r.validate()?;
        let info = self.info()?;
        let d = core::current(&SqlReader(&self.connection))?
            .ok_or_else(|| storage("missing OLMo setup"))?;
        if d.public_workspace.as_ref().is_some_and(|v| v.release != *r) {
            return Err(storage("workspace release changed"));
        }
        let paused = self
            .entity("lab:control")?
            .and_then(|v| v.data["paused"].as_bool())
            .ok_or_else(|| storage("missing lab pause"))?;
        let mut actions = Vec::new();
        for role in workspace::ROLES {
            let action = d
                .public_workspace
                .as_ref()
                .and_then(|v| v.actions.get(role));
            let consumed = self.receipt(&workspace::id(role, "consume"))?;
            let observed = self.receipt(&workspace::id(role, "observed"))?;
            let terminal = action.and_then(|v| v.terminal.as_ref());
            if action.is_some() != consumed.is_some() || terminal.is_some() != observed.is_some() {
                return Err(storage("workspace action and receipt disagree"));
            }
            let contribution = action
                .map(|a| lab_accounting::execution_contribution(&a.ledger))
                .transpose()
                .map_err(storage)?;
            let status = match (terminal, action) {
                (Some(t), _) if t["success"] == true => "verified",
                (Some(_), _) => "failed",
                (_, Some(a)) if a.uncertain => "uncertain",
                (_, Some(_)) => "consumed",
                _ => "unconsumed",
            };
            actions.push(json!({"role":role,"state":status,"consumption_head":consumed.as_ref().map(|x|&x.head),"consumption_request_sha256":consumed.as_ref().map(|x|&x.request_hash),
                "observation_head":observed.as_ref().map(|x|&x.head),"verified_observation_sha256":action.and_then(|v|v.verified_observation_sha256.as_ref()),
                "terminal":terminal,"held_nano_usd":contribution.as_ref().map_or(0,|v|v.reserved_nano_usd.get()).to_string(),
                "settled_nano_usd":contribution.as_ref().map_or(0,|v|v.spent_nano_usd.get()).to_string()}));
        }
        Ok(
            json!({"schema":"olmo-public-workspace-progress/1","generation":info.generation,"sequence":info.sequence,"head":info.head,"lab_paused":paused,
                "origin_sequence":1418,"release_sha256":lab_core::reserved_paid::digest(r)?,"maximum_new_reservation_nano_usd":2*core::CPU_EACH,"actions":actions}),
        )
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::{
        paired_volume::tests as predecessor,
        tests::{cmd, reserve},
    };
    use super::*;
    use lab_core::olmo_setup::volume_markers as m;

    pub(in super::super) fn fixture(cap: i64) -> (tempfile::TempDir, Store, workspace::Release, Value) {
        let (dir, mut db, pair) = predecessor::fixture(cap);
        let consume = predecessor::claim(&db, &pair);
        let paid = db
            .supervised_olmo_paired_volume(&consume, &pair)
            .unwrap()
            .receipt;
        let observation = predecessor::observed(&db, &paid.head, &pair);
        let projected = core::decide(&observation, &SqlReader(&db.connection)).unwrap();
        let frames: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_public_workspace_generated_v2.json"
        ))
        .unwrap();
        let mut previous: m::Release = serde_json::from_str(include_str!(
            "../../labd/src/olmo_cpu_clone/service/corrected_storage_fixture.json"
        ))
        .unwrap();
        previous.selection.markers = serde_json::from_value(frames["grants"].clone()).unwrap();
        previous.selection_sha256 = lab_core::reserved_paid::digest(&previous.selection).unwrap();
        previous.cpu.input_sha256 = frames["prepare"]["input_sha256"].as_str().unwrap().into();
        previous.budget_approval_sha256 = pair.budget_approval_sha256.clone();
        previous.validate().unwrap();
        let request = |role: &str| m::CpuRequest {
            request_sha256: frames[role]["request_sha256"].as_str().unwrap().into(),
            guest_sha256: frames[role]["guest_sha256"].as_str().unwrap().into(),
            request_bytes: frames[role]["create_proof"]["request_hex"]
                .as_str()
                .unwrap()
                .len()
                / 2,
        };
        let projected_setup = projected
            .writes
            .into_iter()
            .find(|v| v.key == core::KEY)
            .unwrap();
        let mut data: core::Data = serde_json::from_value(projected_setup.data).unwrap();
        data.volume_ids
            .insert("assets".into(), "vo-rUknypf0Im1OWVqfFfZY5w".into());
        for (role, g) in &previous.selection.markers {
            data.volume_ids.insert(role.clone(), g.volume_id.clone());
        }
        let r = workspace::Release {
            schema: "olmo-public-workspace-release/1".into(),
            generation: core::mount_layout::GENERATION.into(),
            budget_approval_sha256: pair.budget_approval_sha256.clone(),
            marker_selection_sha256: previous.selection_sha256.clone(),
            valid_from_unix_seconds: data.allocation.valid_from_unix_seconds,
            valid_until_unix_seconds: pair.valid_until_unix_seconds,
            cpu: m::CpuRelease {
                sender_sha256: "c".repeat(64),
                input_sha256: previous.cpu.input_sha256.clone(),
                prepare: request("prepare"),
                verify: request("verify"),
            },
        };
        let action = m::Action {
            ledger: data.prepare.clone(),
            consumption_request_sha256: "d".repeat(64),
            verified_observation_sha256: Some("c".repeat(64)),
            incomplete_observation_sha256: None,
            terminal: None,
            uncertain: false,
            consumption_head: None,
        };
        let failed = m::Action {
            terminal: Some(json!({"success":false,"sandbox_id":"sb-prior","task_id":"ta-prior"})),
            verified_observation_sha256: None,
            ..action.clone()
        };
        data.volume_markers = Some(m::Enrollment {
            release: previous,
            actions: [
                ("scratch".into(), action.clone()),
                ("publication".into(), action),
                ("prepare".into(), failed),
            ]
            .into_iter()
            .collect(),
        });
        // A generated partial predecessor: the authentic post-cut commands below still run through Rust/SQLite and the full SDK wire validator.
        let tx = db.connection.transaction().unwrap();
        tx.execute("INSERT INTO events(sequence,command_id,request_hash,previous_head,event_json,head) VALUES(1418,?1,?2,?3,?4,?5)",
            params![paired::OBSERVE_ID,workspace::ORIGIN_REQUEST,paid.head,json!({"command":{"type":paired::OBSERVE}}).to_string(),workspace::ORIGIN]).unwrap();
        tx.execute("INSERT INTO command_receipts(command_id,request_hash,sequence,head,outcome_json) VALUES(?1,?2,1418,?3,?4)",
            params![paired::OBSERVE_ID,workspace::ORIGIN_REQUEST,workspace::ORIGIN,projected.outcome.to_string()]).unwrap();
        tx.execute(
            "UPDATE entities SET version=?1,data_json=?2,updated_sequence=1418 WHERE key=?3",
            params![
                i64::try_from(projected_setup.version).unwrap(),
                serde_json::to_string(&data).unwrap(),
                core::KEY
            ],
        )
        .unwrap();
        tx.execute(
            "UPDATE store_meta SET sequence=1418,head=?1 WHERE singleton=1",
            [workspace::ORIGIN],
        )
        .unwrap();
        tx.commit().unwrap();
        (dir, db, r, frames)
    }
    pub(in super::super) fn claim(db: &Store, r: &workspace::Release, role: &str) -> Envelope {
        cmd(
            db,
            &workspace::id(role, "consume"),
            workspace::CONSUME,
            json!({"role":role,"release":r,"request_sha256":r.request(role).unwrap().request_sha256}),
            &[core::KEY, "budget:legacy", "lab:control"],
        )
    }
    pub(in super::super) fn observe(db: &Store, role: &str, receipt: &Receipt, mut original: Value) -> Envelope {
        original["consumption_head"] = json!(receipt.head);
        cmd(
            db,
            &workspace::id(role, "observed"),
            workspace::OBSERVE,
            json!({"role":role,"original":original,"consumption_command_id":receipt.command_id,"consumption_request_sha256":receipt.request_hash}),
            &[core::KEY],
        )
    }

    fn memory_for(db: &Store) -> MemoryState {
        let mut state = MemoryState::default();
        for name in [
            core::KEY,
            "lab:control",
            "budget:legacy",
            lab_core::olmo_image_cpu::KEY,
        ] {
            let row = db.entity(name).unwrap().unwrap();
            state.entities.insert(name.into(), row);
        }
        state
    }
    fn track_at_tip(db: &Store, state: &mut MemoryState, kind: &str) {
        let row = db.entity(core::KEY).unwrap().unwrap();
        state.track_source(&row, kind, &db.info().unwrap().head);
        state.entities.insert(row.key.clone(), row);
    }
    fn equal_source(db: &Store, state: &MemoryState, kind: &str) {
        assert_eq!(
            state.entity_source_head(core::KEY, kind).unwrap(),
            SqlReader(&db.connection)
                .entity_source_head(core::KEY, kind)
                .unwrap()
        );
    }
    #[test]
    fn public_workspace_historical_replay_matches_sql_at_paired_and_workspace_boundaries() {
        let (_dir, mut db, pr) = predecessor::fixture(30_000_000_000);
        let c = predecessor::claim(&db, &pr);
        let prior = db.supervised_olmo_paired_volume(&c, &pr).unwrap().receipt;
        let obs = predecessor::observed(&db, &prior.head, &pr);
        let mut replay = memory_for(&db);
        // Omitting 1417's source reproduces the pre-fix refusal, independent of any cloud access.
        assert!(core::decide(&obs, &replay).is_err());
        track_at_tip(&db, &mut replay, paired::CONSUME);
        equal_source(&db, &replay, paired::CONSUME);
        assert_eq!(
            core::decide(&obs, &replay).unwrap(),
            core::decide(&obs, &SqlReader(&db.connection)).unwrap()
        );
        db.supervised_olmo_paired_volume(&obs, &pr).unwrap();
        track_at_tip(&db, &mut replay, paired::OBSERVE);
        equal_source(&db, &replay, paired::CONSUME);
        equal_source(&db, &replay, paired::OBSERVE);
        let (_new, mut db, r, frames) = fixture(30_000_000_000);
        let mut replay = memory_for(&db);
        track_at_tip(&db, &mut replay, paired::OBSERVE);
        for role in workspace::ROLES {
            let issue = claim(&db, &r, role);
            assert_eq!(
                core::decide(&issue, &replay).unwrap(),
                core::decide(&issue, &SqlReader(&db.connection)).unwrap()
            );
            let issued = db
                .supervised_olmo_public_workspace(&issue, &r)
                .unwrap()
                .receipt;
            replay = memory_for(&db);
            track_at_tip(&db, &mut replay, workspace::CONSUME);
            equal_source(&db, &replay, paired::OBSERVE);
            equal_source(&db, &replay, workspace::CONSUME);
            let collect = observe(&db, role, &issued, frames[role].clone());
            assert_eq!(
                core::decide(&collect, &replay).unwrap(),
                core::decide(&collect, &SqlReader(&db.connection)).unwrap()
            );
            db.supervised_olmo_public_workspace(&collect, &r).unwrap();
            replay = memory_for(&db);
            track_at_tip(&db, &mut replay, workspace::OBSERVE);
            equal_source(&db, &replay, workspace::CONSUME);
            equal_source(&db, &replay, workspace::OBSERVE);
        }
    }
    // Run locally against originals only when the owner has enrolled their directory.
    // The ordinary Linux release/tests contain no private inputs and use the generated replay above.
    #[test]
    #[ignore]
    fn public_workspace_replays_pinned_historical_observation_on_a_generated_state() {
        use std::path::PathBuf;
        let folder = PathBuf::from(
            std::env::var_os("OLMO_REPLAY_ORIGINAL_PAIR")
                .expect("select local pinned original directory"),
        );
        let mut original = Vec::new();
        for (id, h) in [
            (
                paired::CONSUME_ID,
                "5298ed6af2cabceb7f6b62e4438e9a1f4daf81cf4d387727d07cb2aaab6fe011",
            ),
            (paired::OBSERVE_ID, workspace::ORIGIN_REQUEST),
        ] {
            let raw = std::fs::read(folder.join(format!("{id}.intent.json"))).unwrap();
            assert_eq!(sagrada_lab::sha256(&raw), h);
            let c: Envelope = serde_json::from_slice(&raw).unwrap();
            assert_eq!(lab_core::request_hash(&c).unwrap(), h);
            assert_eq!(c.command_id, id);
            paired::validate(&c).unwrap();
            original.push(c);
        }
        let (_dir, mut db, pr) = predecessor::fixture(30_000_000_000);
        let generated = predecessor::claim(&db, &pr);
        db.supervised_olmo_paired_volume(&generated, &pr).unwrap();
        let original_cut = "e67ae5b545807253c5fddcf965b4a5e44cd2df2d0185e10ae2fc2a7adb75678b";
        let o = &original[1];
        assert!(
            o.expected_head.as_deref() == Some(original_cut)
                && o.payload["consumption_head"] == original_cut
        );
        let mut replay = memory_for(&db);
        let mut row = replay.entities[core::KEY].clone();
        row.version = o.preconditions[core::KEY];
        replay.entities.insert(row.key.clone(), row.clone());
        assert!(core::decide(o, &replay).is_err());
        replay.track_source(&row, &original[0].command_type, original_cut);
        let applied = core::decide(o, &replay).expect("exact original decision must replay");
        let raw = std::fs::read(folder.join(format!("{}.reader-receipt.json", paired::OBSERVE_ID)))
            .unwrap();
        assert_eq!(
            sagrada_lab::sha256(&raw),
            "d8ef06e3232817106f7ff5009a756b69a6d862fa20c5e9e8365767e344015d84"
        );
        let receipt: Receipt = serde_json::from_slice(&raw).unwrap();
        assert!(
            receipt.sequence == 1418
                && receipt.head == workspace::ORIGIN
                && applied.outcome == receipt.outcome
        );
    }
    #[test]
    fn public_workspace_commits_two_distinct_complete_originals_once_and_preserves_holds() {
        let (_dir, mut db, r, frames) = fixture(30_000_000_000);
        let initial = reserve(&db);
        assert!(db
            .supervised_olmo_public_workspace(&claim(&db, &r, "verify"), &r)
            .is_err());
        for (i, role) in workspace::ROLES.into_iter().enumerate() {
            let request = claim(&db, &r, role);
            assert!(db.supervised_olmo_setup(&request).is_err());
            let response = db.supervised_olmo_public_workspace(&request, &r).unwrap();
            assert_eq!(
                response.fresh_handoff.unwrap()["schema"],
                "olmo-verified-workspace-handoff/2"
            );
            assert!(db
                .supervised_olmo_public_workspace(&request, &r)
                .unwrap()
                .fresh_handoff
                .is_none());
            let receipt = response.receipt;
            let mut wrong = observe(&db, role, &receipt, frames[role].clone());
            wrong.payload["original"]["report"]["asset"]["worker_uid"] = json!(0);
            assert!(db.supervised_olmo_public_workspace(&wrong, &r).is_err());
            let crossed = observe(
                &db,
                role,
                &receipt,
                frames[if i == 0 { "verify" } else { "prepare" }].clone(),
            );
            assert!(db.supervised_olmo_public_workspace(&crossed, &r).is_err());
            if i == 0 {
                let n = cmd(
                    &db,
                    &workspace::id(role, "uncertain"),
                    workspace::NOTE,
                    json!({"role":role,"consumption_command_id":receipt.command_id,"consumption_request_sha256":receipt.request_hash,"reason":"incomplete_observation"}),
                    &[core::KEY],
                );
                db.supervised_olmo_public_workspace(&n, &r).unwrap();
                assert!(db
                    .supervised_olmo_public_workspace(&claim(&db, &r, "verify"), &r)
                    .is_err());
            }
            let ok = observe(&db, role, &receipt, frames[role].clone());
            let observed = db
                .supervised_olmo_public_workspace(&ok, &r)
                .unwrap()
                .receipt;
            let before = db.info().unwrap();
            assert_eq!(
                db.supervised_olmo_public_workspace(&ok, &r)
                    .unwrap()
                    .receipt
                    .head,
                observed.head
            );
            let row = &db.olmo_public_workspace_progress(&r).unwrap()["actions"][i];
            assert_eq!(row["state"], "verified");
            assert_eq!(row["observation_head"], observed.head);
            assert_eq!(row["held_nano_usd"], "5000000");
            assert_eq!(db.info().unwrap(), before);
            assert_eq!(
                reserve(&db) - initial,
                (i as i128 + 1) * i128::from(core::CPU_EACH)
            );
        }
        assert_eq!(
            db.olmo_public_workspace_progress(&r).unwrap()["lab_paused"],
            true
        );
        assert_eq!(
            db.olmo_setup_progress().unwrap()["setup"]["verified_steps"],
            2
        );
    }

    #[test]
    fn public_workspace_refuses_unfunded_wrong_predecessor_and_unenrolled_role() {
        let (_dir, mut db, r, _frames) = fixture(11_210_000_000);
        let before = db.info().unwrap();
        let claim = claim(&db, &r, "prepare");
        assert!(db.supervised_olmo_public_workspace(&claim, &r).is_err());
        let mut foreign = claim.clone();
        foreign.payload["role"] = json!("scratch");
        assert!(db.supervised_olmo_public_workspace(&foreign, &r).is_err());
        let mut swapped = r.clone();
        swapped.cpu.sender_sha256 = "0".repeat(64);
        assert!(db
            .supervised_olmo_public_workspace(&claim, &swapped)
            .is_err());
        assert_eq!(db.info().unwrap(), before);
    }
}
