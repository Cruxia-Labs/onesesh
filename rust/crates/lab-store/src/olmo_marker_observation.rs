//! A single, read-only marker observation following a verified failed preparation.
use super::*;
use lab_core::olmo_setup::{
    marker_observation as diagnostic, public_workspace as workspace, volume_markers,
};

pub(super) fn handoff(c: &Envelope, receipt: &Receipt) -> Value {
    let r = &c.payload["release"];
    json!({"schema":"olmo-marker-metadata-handoff/1","role":diagnostic::ROLE,"generation":r["generation"],
        "consumption_command_id":receipt.command_id,"consumption_sequence":receipt.sequence,"consumption_head":receipt.head,
        "consumption_request_sha256":receipt.request_hash,"request_bytes":r["request_bytes"],
        "predecessor_head":r["predecessor_head"],"predecessor_command_id":r["predecessor_command_id"],"predecessor_request_sha256":r["predecessor_request_sha256"],
        "request_sha256":r["request_sha256"],"guest_sha256":r["guest_sha256"],"marker_sha256s":r["marker_sha256s"],
        "marker_selection_sha256":r["marker_selection_sha256"],"maximum_provider_starts":1,"reservation_nano_usd":core::CPU_EACH,
        "valid_until_unix_seconds":r["valid_until_unix_seconds"]})
}

fn custody_conflict() -> LabError {
    LabError::Conflict(
        "marker diagnostic differs from the retained prepare attempt, failure or marker enrollment"
            .into(),
    )
}

impl Store {
    pub(super) fn marker_predecessor_event(
        &self,
        generation: &str,
        id: &str,
        kind: &str,
    ) -> Result<(Receipt, Event), LabError> {
        let receipt = self.receipt(id)?.ok_or_else(custody_conflict)?;
        let (previous, raw): (String, String) = self.connection.query_row(
            "SELECT previous_head,event_json FROM events WHERE command_id=?1 AND sequence=?2 AND request_hash=?3 AND head=?4",
            params![id,integer(receipt.sequence)?,receipt.request_hash,receipt.head],
            |row| Ok((row.get(0)?, row.get(1)?))).optional().map_err(storage)?.ok_or_else(custody_conflict)?;
        if event_hash(raw.as_bytes()) != receipt.head {
            return Err(custody_conflict());
        }
        let event: Event = serde_json::from_str(&raw).map_err(storage)?;
        if event.command.command_id != id
            || event.command.command_type != kind
            || event.generation != generation
            || event.previous_head != previous
            || event.command.expected_head.as_ref() != Some(&previous)
            || event.sequence != receipt.sequence
            || event.outcome != receipt.outcome
            || event.request_hash != receipt.request_hash
            || request_hash(&event.command)? != receipt.request_hash
        {
            return Err(custody_conflict());
        }
        Ok((receipt, event))
    }

    pub(super) fn marker_observation_source(
        &self,
        release: &diagnostic::Release,
        data: &core::Data,
    ) -> Result<(), LabError> {
        let (issued, issue) = self.marker_predecessor_event(
            &release.generation,
            &workspace::id("prepare", "consume"),
            workspace::CONSUME,
        )?;
        let (collected, collection) = self.marker_predecessor_event(
            &release.generation,
            &workspace::id("prepare", "observed"),
            workspace::OBSERVE,
        )?;
        let consumed: workspace::Consume =
            serde_json::from_value(issue.command.payload).map_err(storage)?;
        let observed: volume_markers::Observation =
            serde_json::from_value(collection.command.payload).map_err(storage)?;
        let prior = data
            .public_workspace
            .as_ref()
            .ok_or_else(custody_conflict)?;
        let prior_prepare = prior.actions.get("prepare").ok_or_else(custody_conflict)?;
        let markers = &data
            .volume_markers
            .as_ref()
            .ok_or_else(custody_conflict)?
            .release;
        markers.validate()?;
        // The preparation request & both marker bodies must derive from the original
        // enrollment. The ordering on the diagnostic wire is scratch, publication.
        if release.generation != self.info()?.generation
            || data.allocation.generation != release.generation
            || data.allocation.budget_approval_sha256 != release.budget_approval_sha256
            || prior.release != consumed.release
            || consumed.role != "prepare"
            || observed.role != "prepare"
            || prior.release.marker_selection_sha256 != release.marker_selection_sha256
            || markers.selection_sha256 != release.marker_selection_sha256
            || markers.cpu.input_sha256 != prior.release.cpu.input_sha256
            || ["scratch", "publication"]
                .iter()
                .zip(&release.marker_sha256s)
                .any(|(role, hash)| {
                    markers.selection.markers.get(*role).is_none_or(|g| {
                        g.content_sha256 != *hash
                            || data.volume_ids.get(*role) != Some(&g.volume_id)
                    })
                })
            || collected.command_id != release.predecessor_command_id
            || collected.head != release.predecessor_head
            || collected.request_hash != release.predecessor_request_sha256
            || issued.sequence >= collected.sequence
            || consumed.request_sha256 != prior.release.cpu.prepare.request_sha256
            || observed.consumption_command_id != issued.command_id
            || observed.consumption_request_sha256 != issued.request_hash
            || observed.original["consumption_head"] != issued.head
            || prior_prepare.consumption_request_sha256 != issued.request_hash
            || prior_prepare.consumption_head.as_ref() != Some(&issued.head)
            || prior_prepare.terminal.as_ref() != Some(&collected.outcome["terminal"])
        {
            return Err(custody_conflict());
        }
        let terminal = workspace::bound_terminal(&prior.release, &observed)?;
        if !diagnostic::previous_failure(&terminal) || terminal != collected.outcome["terminal"] {
            return Err(custody_conflict());
        }
        Ok(())
    }

    pub fn supervised_olmo_marker_observation(
        &mut self,
        c: &Envelope,
        release: &diagnostic::Release,
    ) -> Result<Response, LabError> {
        validate_envelope(c)?;
        diagnostic::validate(c)?;
        release.validate()?;
        let data = core::current(&SqlReader(&self.connection))?.ok_or_else(custody_conflict)?;
        self.marker_observation_source(release, &data)?;
        if data
            .marker_observation
            .as_ref()
            .is_some_and(|enrollment| enrollment.release != *release)
        {
            return Err(custody_conflict());
        }
        if c.command_type == diagnostic::CONSUME {
            let claim: diagnostic::Consume =
                serde_json::from_value(c.payload.clone()).map_err(storage)?;
            if claim.release != *release {
                return Err(custody_conflict());
            }
        } else {
            let issued = self
                .receipt(diagnostic::CONSUME_ID)?
                .ok_or_else(custody_conflict)?;
            if data.marker_observation.is_none()
                || c.payload["consumption_command_id"] != issued.command_id
                || c.payload["consumption_request_sha256"] != issued.request_hash
                || (c.command_type == diagnostic::OBSERVE
                    && c.payload["original"]["consumption_head"] != issued.head)
            {
                return Err(custody_conflict());
            }
        }
        self.commit_olmo_setup(c)
    }

    pub fn olmo_marker_observation_progress(
        &self,
        release: &diagnostic::Release,
    ) -> Result<Value, LabError> {
        release.validate()?;
        let info = self.info()?;
        let data = core::current(&SqlReader(&self.connection))?.ok_or_else(custody_conflict)?;
        self.marker_observation_source(release, &data)?;
        if data
            .marker_observation
            .as_ref()
            .is_some_and(|e| e.release != *release)
        {
            return Err(custody_conflict());
        }
        let action = data.marker_observation.as_ref().map(|e| &e.action);
        let consumed = self.receipt(diagnostic::CONSUME_ID)?;
        let observed = self.receipt(diagnostic::OBSERVE_ID)?;
        let terminal = action.and_then(|a| a.terminal.as_ref());
        if action.is_some() != consumed.is_some()
            || terminal.is_some() != observed.is_some()
            || action
                .zip(consumed.as_ref())
                .is_some_and(|(a, r)| a.consumption_request_sha256 != r.request_hash)
            || terminal
                .zip(observed.as_ref())
                .is_some_and(|(t, r)| t != &r.outcome["terminal"])
        {
            return Err(storage("marker diagnostic action and receipts disagree"));
        }
        let cost = action
            .map(|a| lab_accounting::execution_contribution(&a.ledger))
            .transpose()
            .map_err(storage)?;
        let paused = self
            .entity("lab:control")?
            .and_then(|e| e.data["paused"].as_bool())
            .ok_or_else(|| storage("missing lab pause"))?;
        // The terminal projection contains only the wire validator's closed metadata
        // report and references. The complete original SDK frames remain private.
        let state = match (terminal, action) {
            (Some(_), _) => "observed",
            (_, Some(a)) if a.uncertain => "uncertain",
            (_, Some(_)) => "consumed",
            _ => "unconsumed",
        };
        Ok(
            json!({"schema":"olmo-marker-metadata-progress/1","generation":info.generation,"sequence":info.sequence,"head":info.head,
            "lab_paused":paused,"role":diagnostic::ROLE,"state":state,"release_sha256":lab_core::reserved_paid::digest(release)?,
            "predecessor_head":release.predecessor_head,"consumption_head":consumed.as_ref().map(|r|&r.head),
            "consumption_request_sha256":consumed.as_ref().map(|r|&r.request_hash),"observation_head":observed.as_ref().map(|r|&r.head),
            "verified_observation_sha256":action.and_then(|a|a.verified_observation_sha256.as_ref()),"terminal":terminal,"setup_credit":false,
            "maximum_new_reservation_nano_usd":core::CPU_EACH,"held_nano_usd":cost.as_ref().map_or(0,|v|v.reserved_nano_usd.get()).to_string(),
            "settled_nano_usd":cost.as_ref().map_or(0,|v|v.spent_nano_usd.get()).to_string()}),
        )
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::{
        public_workspace::tests as predecessor,
        tests::{cmd, reserve},
    };
    use super::*;

    pub(in super::super) fn fixture(cap: i64) -> (tempfile::TempDir, Store, diagnostic::Release) {
        let (dir, mut db, prior, frames) = predecessor::fixture(cap);
        // Assemble the generated pre-cut state. All later claims and observations
        // go through the actual Store, including the marker diagnostic's precondition.
        let mut data = core::current(&SqlReader(&db.connection)).unwrap().unwrap();
        assert!(data.actions.is_empty());
        for step in core::STAGES[..4].iter().copied() {
            let id = format!("generated-observed-{}", step.label());
            data.actions.push(core::Action {
                step, consumption_command_id: id.clone(),
                selection_sha256: sagrada_lab::sha256(format!("{id}:selection").as_bytes()),
                operator_result_sha256: Some(sagrada_lab::sha256(format!("{id}:result").as_bytes())),
                unresolved_note: None, sandbox_id: None, task_id: None,
            });
        }
        db.connection.execute("UPDATE entities SET data_json=?1 WHERE key=?2 AND updated_sequence=1418",
            params![serde_json::to_string(&data).unwrap(),core::KEY]).unwrap();
        let c = predecessor::claim(&db, &prior, "prepare");
        let old = db
            .supervised_olmo_public_workspace(&c, &prior)
            .unwrap()
            .receipt;
        let mut failed = frames["prepare"].clone();
        let delta: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_public_workspace_generated_marker_failure_delta.json"
        ))
        .unwrap();
        failed
            .as_object_mut()
            .unwrap()
            .extend(delta.as_object().unwrap().clone());
        let c = predecessor::observe(&db, "prepare", &old, failed);
        let proof = db
            .supervised_olmo_public_workspace(&c, &prior)
            .unwrap()
            .receipt;
        assert_eq!(
            proof.outcome["terminal"]["failure_diagnostic"]["condition"],
            "marker_metadata"
        );
        let req: Value = serde_json::from_str(include_str!(
            "../../lab-core/tests/fixtures/olmo_marker_metadata_generated_request_v1.json"
        ))
        .unwrap();
        let r = diagnostic::Release {
            schema: "olmo-marker-metadata-release/1".into(),
            generation: prior.generation,
            budget_approval_sha256: prior.budget_approval_sha256,
            marker_selection_sha256: prior.marker_selection_sha256,
            marker_sha256s: serde_json::from_value(req["markers"].clone()).unwrap(),
            predecessor_head: proof.head,
            predecessor_command_id: proof.command_id,
            predecessor_request_sha256: proof.request_hash,
            valid_from_unix_seconds: prior.valid_from_unix_seconds,
            valid_until_unix_seconds: prior.valid_until_unix_seconds,
            guest_sha256: diagnostic::GUEST_SHA.into(),
            request_sha256: req["request_sha256"].as_str().unwrap().into(),
            request_bytes: req["request_bytes"].as_u64().unwrap() as usize,
        };
        (dir, db, r)
    }

    pub(in super::super) fn claim(db: &Store, r: &diagnostic::Release) -> Envelope {
        cmd(
            db,
            diagnostic::CONSUME_ID,
            diagnostic::CONSUME,
            json!({"role":diagnostic::ROLE,"release":r,"request_sha256":r.request_sha256}),
            &[core::KEY, "budget:legacy", "lab:control"],
        )
    }

    #[test]
    fn marker_observation_preserves_old_holds_and_setup_credit_and_collects_once_after_expiry() {
        let (_dir, mut db, mut r) = fixture(30_000_000_000);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        r.valid_until_unix_seconds = now + 3;
        let current = db.info().unwrap();
        let credit = db.olmo_setup_progress().unwrap()["setup"]["verified_steps"].clone();
        assert_eq!(
            db.olmo_marker_observation_progress(&r).unwrap()["state"],
            "unconsumed"
        );
        assert_eq!(db.info().unwrap(), current);
        let before = reserve(&db);
        let c = claim(&db, &r);
        assert!(db.supervised_olmo_setup(&c).is_err());
        let mut expired = r.clone();
        expired.valid_until_unix_seconds = now;
        assert!(db
            .supervised_olmo_marker_observation(&claim(&db, &expired), &expired)
            .is_err());
        assert_eq!(reserve(&db), before);
        let issued = db.supervised_olmo_marker_observation(&c, &r).unwrap();
        let ticket = issued.fresh_handoff.unwrap();
        assert_eq!(ticket["schema"], "olmo-marker-metadata-handoff/1");
        assert_eq!(ticket["maximum_provider_starts"], 1);
        assert_eq!(ticket["marker_sha256s"], json!(r.marker_sha256s));
        let after = reserve(&db);
        assert_eq!(after - before, i128::from(core::CPU_EACH));
        let expires =
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(r.valid_until_unix_seconds + 1);
        if let Ok(remaining) = expires.duration_since(std::time::SystemTime::now()) {
            std::thread::sleep(remaining);
        }
        let duplicate = db.supervised_olmo_marker_observation(&c, &r).unwrap();
        assert!(duplicate.fresh_handoff.is_none());
        assert_eq!(duplicate.receipt, issued.receipt);
        let note = cmd(
            &db,
            diagnostic::NOTE_ID,
            diagnostic::NOTE,
            json!({"role":diagnostic::ROLE,
            "reason":"incomplete_observation","consumption_command_id":issued.receipt.command_id,"consumption_request_sha256":issued.receipt.request_hash}),
            &[core::KEY],
        );
        db.supervised_olmo_marker_observation(&note, &r).unwrap();
        assert_eq!(
            db.olmo_marker_observation_progress(&r).unwrap()["state"],
            "uncertain"
        );
        assert_eq!(reserve(&db), after);
        let mut original: Value = serde_json::from_str(include_str!(
            "../../lab-core/tests/fixtures/olmo_marker_metadata_collected_failure_v1.json"
        ))
        .unwrap();
        original["consumption_head"] = json!(issued.receipt.head);
        let collected = cmd(
            &db,
            diagnostic::OBSERVE_ID,
            diagnostic::OBSERVE,
            json!({"role":diagnostic::ROLE,
            "consumption_command_id":issued.receipt.command_id,"consumption_request_sha256":issued.receipt.request_hash,"original":original}),
            &[core::KEY],
        );
        let mut wrong = collected.clone();
        wrong.payload["original"]["consumption_head"] = json!(r.predecessor_head);
        assert!(db.supervised_olmo_marker_observation(&wrong, &r).is_err());
        let result = db
            .supervised_olmo_marker_observation(&collected, &r)
            .unwrap();
        assert!(result.fresh_handoff.is_none());
        assert_eq!(
            result.receipt.outcome["terminal"]["measurement_status"],
            "incomplete"
        );
        let snapshot = db.info().unwrap();
        assert_eq!(
            db.supervised_olmo_marker_observation(&collected, &r)
                .unwrap()
                .receipt,
            result.receipt
        );
        assert!(db
            .supervised_olmo_marker_observation(&c, &r)
            .unwrap()
            .fresh_handoff
            .is_none());
        let progress = db.olmo_marker_observation_progress(&r).unwrap();
        assert_eq!(progress["state"], "observed");
        assert_eq!(progress["held_nano_usd"], core::CPU_EACH.to_string());
        assert_eq!(progress["settled_nano_usd"], "0");
        assert_eq!(progress["setup_credit"], false);
        assert!(!progress.to_string().contains("response_hex"));
        assert_eq!(reserve(&db), after);
        let owner_view = db.olmo_setup_progress().unwrap();
        assert_eq!(owner_view["setup"]["verified_steps"], credit);
        assert_eq!(owner_view["setup"]["total_steps"], 6);
        let held = owner_view["setup"]["obligations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["role"] == diagnostic::ROLE)
            .unwrap();
        assert_eq!(held["held_nano_usd"], core::CPU_EACH.to_string());
        assert_eq!(db.info().unwrap(), snapshot);
    }

    #[test]
    fn marker_observation_requires_exact_original_failure_and_ordered_marker_bodies() {
        let (_dir, mut db, r) = fixture(30_000_000_000);
        let before = db.info().unwrap();
        let held = reserve(&db);
        let mut different_request = r.clone();
        different_request.predecessor_request_sha256 = "1".repeat(64);
        let mut reordered = r.clone();
        reordered.marker_sha256s.swap(0, 1);
        for changed in [different_request, reordered] {
            let c = claim(&db, &changed);
            assert!(db.supervised_olmo_marker_observation(&c, &changed).is_err());
            assert!(db.olmo_marker_observation_progress(&changed).is_err());
        }
        let mut snapshot = core::current(&SqlReader(&db.connection)).unwrap().unwrap();
        snapshot
            .public_workspace
            .as_mut()
            .unwrap()
            .release
            .cpu
            .input_sha256 = "0".repeat(64);
        assert!(db.marker_observation_source(&r, &snapshot).is_err());
        assert_eq!(reserve(&db), held);
        assert_eq!(db.info().unwrap(), before);
    }
    #[test]
    fn marker_observation_rejects_one_nano_short_with_predecessor_holds_intact() {
        let (_template, db, _) = fixture(30_000_000_000);
        let totals = lab_core::execution::budget(&SqlReader(&db.connection), "legacy")
            .unwrap()
            .1
            .totals;
        let committed = totals.reserved_nano_usd.get() + totals.spent_nano_usd.get();
        let cap = i64::try_from(committed + i128::from(core::CPU_EACH) - 1).unwrap();
        let (_dir, mut db, r) = fixture(cap);
        let before = db.info().unwrap();
        let held = reserve(&db);
        assert!(db
            .supervised_olmo_marker_observation(&claim(&db, &r), &r)
            .is_err());
        assert_eq!(db.info().unwrap(), before);
        assert_eq!(reserve(&db), held);
        assert!(db.receipt(diagnostic::CONSUME_ID).unwrap().is_none());
    }
}
