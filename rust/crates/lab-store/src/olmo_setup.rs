//! Private supervised setup command admission. After a lost HTTP response a
//! retained receipt can be inspected, but never issues another handoff.
use super::*;
#[path = "olmo_bound_workspace.rs"]
mod bound_workspace;
#[path = "olmo_marker_observation.rs"]
mod marker_observation;
#[path = "olmo_public_workspace.rs"]
mod public_workspace;
#[path = "olmo_paired_volume.rs"]
mod paired_volume;
#[path = "olmo_volume_markers.rs"]
mod volume_markers;
use lab_core::{olmo_setup as core, olmo_setup_effect::Step};
use serde_json::{json, Value};

#[path = "olmo_fresh_storage.rs"]
mod fresh_storage;

#[derive(Serialize)]
pub struct Response {
    pub receipt: Receipt,
    pub fresh_handoff: Option<Value>,
}

impl Store {
    #[cfg(target_os = "linux")]
    fn verify_setup_origin(&self, a: &core::Allocation) -> Result<(), LabError> {
        let app = self.olmo_import_app()?;
        let image = self.olmo_image_receipt(&a.image_observation_id)?;
        if self.info()?.generation != a.generation
            || app["observation_id"] != a.app_observation_id
            || app["app_id"] != a.app_id
            || image["image_id"] != a.image_id
        {
            return Err(LabError::Conflict(
                "setup requires the same completed imported app and image originals".into(),
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    fn verify_setup_origin(&self, _: &core::Allocation) -> Result<(), LabError> {
        Err(LabError::Invalid(
            "OLMo setup requires Linux import custody".into(),
        ))
    }

    pub(crate) fn audit_olmo_setup_origin(&self) -> Result<(), LabError> {
        if let Some(d) = core::current(&SqlReader(&self.connection))? {
            self.verify_setup_origin(&d.allocation)?;
            if let Some(recovered) = d.root_recovery.as_ref() {
                let open = self.root_prepare_opening()?;
                if recovered.opening_head != open.head {
                    return Err(LabError::Storage(
                        "retained root-recovery opening changed".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// A freshly paid GPU start must use the actual three provisioned volumes
    /// and the original imported image. An earlier receipt remains readable.
    pub(crate) fn check_olmo_setup_deployment(
        &self,
        active: &lab_core::activation::ActivationData,
        role: lab_core::olmo::Role,
        attempt:&str,
    ) -> Result<(), LabError> {
        let refuse = || {
            LabError::Conflict("Fresh GPU start requires all six observed setup steps and matching held volume selection".into())
        };
        let [lab_core::activation::Capability::Olmo { campaign, .. }] =
            active.document.capabilities.as_slice()
        else {
            return Err(refuse());
        };
    let resolved_campaign=lab_core::olmo_recovery::selected_campaign(&SqlReader(&self.connection),&active.activation_id,campaign,role,attempt)?;
    let campaign=resolved_campaign.as_ref();
        let d = core::current(&SqlReader(&self.connection))?.ok_or_else(refuse)?;
        let stage = campaign.stages.get(&role).ok_or_else(refuse)?;
        let raw = self
            .private_archives
            .read(&stage.sender_release_sha256)
            .map_err(storage)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(storage)?
            .as_secs();
        let forward = if matches!(campaign.schema.as_str(),"olmo-three-update-campaign/2"|"olmo-three-update-campaign/3") {
            if lab_core::activation::document_id(&active.document)? != active.activation_id {
                return Err(refuse());
            }
            #[cfg(target_os = "linux")]
            {
                let (lineage, captured) = self.olmo_forward_storage_basis(&active.activation_id)?.ok_or_else(refuse)?;
                let ready = crate::olmo_storage_readiness::resolve_bound_at(
                    &self.connection, &self.info()?, &lineage.release, captured
                )?;
                Some((lineage.readiness_sha256.as_str(), ready))
            }
            #[cfg(not(target_os = "linux"))]
            return Err(refuse());
        } else {
            None
        };
        fresh_storage::require_deployment(&d, &active.document.target_generation,
            campaign, role, &raw, now, forward)
    }

    pub fn olmo_setup_selection(&self, step: Step) -> Result<Value, LabError> {
        let data = core::current(&SqlReader(&self.connection))?
            .ok_or_else(|| LabError::Conflict("OLMo setup is not allocated".into()))?;
        let selected = data.selection(step)?;
        Ok(
            json!({"selection_sha256":lab_core::reserved_paid::digest(&selected)?,"selection":selected,"dispatch_authorized":false}),
        )
    }

    pub fn olmo_setup_root_recovery_selection(&self, step: Step) -> Result<Value, LabError> {
        self.check_root_prepare_originals()?;
        let data = core::current(&SqlReader(&self.connection))?
            .ok_or_else(|| LabError::Conflict("setup not allocated".into()))?;
        let selected = core::root_recovery::selection(&data, step)?;
        Ok(
            json!({"selection_sha256":lab_core::reserved_paid::digest(&selected)?,
            "selection":selected,"dispatch_authorized":false}),
        )
    }

    fn check_root_prepare_originals(&self) -> Result<(), LabError> {
        for (id, sequence, head) in [
            (
                core::root_recovery::OLD_PREPARE,
                1398,
                "5338ab831e2f743814c1df3daef0e80b779d9d7312ffa61223d5d9f360cfd69b",
            ),
            (
                "olmo-setup-prepare-uncertain",
                1399,
                "e7134f1831d5cfbfd64724a4f80bee0ae0283a14f31bc3eae46636dd08f3046d",
            ),
            (
                "olmo-setup-after-seed-recovery-close-01",
                1400,
                core::root_recovery::CLOSED,
            ),
        ] {
            if self
                .receipt(id)?
                .is_none_or(|q| q.sequence != sequence || q.head != head)
            {
                return Err(LabError::Conflict(
                    "missing original failed prepare and pause".into(),
                ));
            }
        }
        Ok(())
    }

    fn root_prepare_opening(&self) -> Result<Receipt, LabError> {
        self.check_root_prepare_originals()?;
        let refuse = || LabError::Conflict("root recovery requires its exact 1401 opening".into());
        let open = self
            .receipt(core::root_recovery::OPEN)?
            .ok_or_else(refuse)?;
        let event: String=self.connection.query_row("SELECT event_json FROM events WHERE command_id=?1 AND sequence=1401 AND previous_head=?2 AND head=?3",
                params![core::root_recovery::OPEN,core::root_recovery::CLOSED,&open.head],|row|row.get(0)).optional().map_err(storage)?.ok_or_else(refuse)?;
        let e: Event = serde_json::from_str(&event).map_err(storage)?;
        if event_hash(event.as_bytes()) != open.head
            || open.sequence != 1401
            || open.outcome
                != json!({"entity_key":"lab:control","version":core::root_recovery::OPEN_CONTROL_VERSION})
            || e.command.command_type != "lab.pause"
            || e.command.command_id != open.command_id
            || e.command.expected_head.as_deref() != Some(core::root_recovery::CLOSED)
            || e.command.payload != json!({"paused":false})
            || e.command.preconditions.get("lab:control")
                != Some(&(core::root_recovery::OPEN_CONTROL_VERSION - 1))
        {
            return Err(refuse());
        }
        Ok(open)
    }

    pub fn olmo_setup_seed_recovery_selection(&self) -> Result<Value, LabError> {
        let data = core::current(&SqlReader(&self.connection))?
            .ok_or_else(|| LabError::Conflict("OLMo setup is not allocated".into()))?;
        let selected = core::recovery::selection(&data)?;
        Ok(
            json!({"selection_sha256":lab_core::reserved_paid::digest(&selected)?,
                  "selection":selected,"dispatch_authorized":false}),
        )
    }

    pub fn supervised_olmo_setup(&mut self, c: &Envelope) -> Result<Response, LabError> {
        if !core::is_command(&c.command_type) {
            return Err(LabError::Invalid(
                "expected a fixed OLMo setup command".into(),
            ));
        }
        if core::bound_workspace::is_command(&c.command_type) {
            return Err(LabError::Invalid(
                "workspace operation requires its installed release".into(),
            ));
        }
        if matches!(c.command_type.as_str(), core::marker_observation::CONSUME | core::marker_observation::NOTE | core::marker_observation::OBSERVE) {
            return Err(LabError::Invalid("marker observation requires its own enrolled release".into()));
        }
        if core::public_workspace::is_command(&c.command_type) {return Err(LabError::Invalid("public workspace requires its own enrolled release".into()));}
        if core::paired_volume::is_command(&c.command_type) {
            return Err(LabError::Invalid("paired-volume smoke requires the separately enrolled release".into()));
        }
        if core::volume_markers::is_command(&c.command_type) {
            return Err(LabError::Invalid("volume markers require their separately enrolled sender and selection".into()));
        }
        validate_envelope(c)?;
        if let Some(receipt) = self.receipt(&c.command_id)? {
            if receipt.request_hash != request_hash(c)? {
                return Err(LabError::Conflict(
                    "setup command ID binds a different request".into(),
                ));
            }
            return Ok(Response {
                receipt,
                fresh_handoff: None,
            });
        }
        match c.command_type.as_str() {
            core::ALLOCATE => self.verify_setup_origin(
                &serde_json::from_value(c.payload.clone()).map_err(storage)?,
            )?,
            core::CONSUME => self.audit_olmo_setup_origin()?,
            core::mount_layout::OBSERVE
                if c.command_id == core::mount_layout::RECOVERY_OBSERVE_ID =>
            {
                use lab_core::olmo_setup::mount_layout as diag;
                let close = self
                    .receipt(diag::CLOSE)?
                    .ok_or_else(|| storage("missing diagnostic close receipt"))?;
                let consume = self
                    .receipt(diag::CONSUME_ID)?
                    .ok_or_else(|| storage("missing diagnostic consumption receipt"))?;
                if close.sequence != 1407
                    || close.head != diag::RECOVERY_CLOSED
                    || close.outcome != json!({"entity_key":"lab:control","version":278})
                    || consume.sequence != 1406
                    || consume.head != diag::RECOVERY_CONSUMPTION
                    || self.receipt(diag::OBSERVE_ID)?.is_some()
                {
                    return Err(LabError::Conflict(
                        "different diagnostic closed cut or prior receipt".into(),
                    ));
                }
            }
            core::mount_layout::CONSUME => {
                let close = self
                    .receipt("olmo-setup-root-window-close-01")?
                    .ok_or_else(|| storage("missing closed CPU window"))?;
                let opening = self
                    .receipt(core::mount_layout::OPEN)?
                    .ok_or_else(|| storage("missing diagnostic opening"))?;
                if close.sequence != 1404
                    || close.head != core::mount_layout::CLOSED
                    || opening.sequence != 1405
                    || opening.head != c.expected_head.as_deref().unwrap_or_default()
                    || opening.outcome != json!({"entity_key":"lab:control","version":277})
                {
                    return Err(LabError::Conflict(
                        "different mount diagnostic window".into(),
                    ));
                }
            }
            core::root_recovery::CONSUME => {
                // Full startup already reopens the imported image. These exact receipts bind
                // this immutable allocation and the still-current approved opening.
                self.root_prepare_opening()?;
            }
            core::recovery::CONSUME => {
                for (id, seq, head) in [
                    (
                        core::recovery::PRIOR_ID,
                        1392,
                        "c91046f706d9c88cf74d4e9c9a32ef7f9ed31194217942fb21b37132f0520afb",
                    ),
                    (
                        "olmo-setup-seed_assets-uncertain",
                        1393,
                        "c58e964a10e077c90b4e31ebd00cf81955c01f0ab7b1e2db23ffede941197955",
                    ),
                    (
                        "olmo-setup-window-original-close",
                        1394,
                        core::recovery::CLOSED,
                    ),
                ] {
                    if self
                        .receipt(id)?
                        .is_none_or(|q| q.head != head || q.sequence != seq)
                    {
                        return Err(LabError::Conflict(
                            "Seed recovery requires the original consume, uncertainty and pause"
                                .into(),
                        ));
                    }
                }
            }
            _ => {}
        }
        self.commit_olmo_setup(c)
    }

    fn commit_olmo_setup(&mut self, c: &Envelope) -> Result<Response, LabError> {
        let marker_request = if core::volume_markers::is_consume(&c.command_type) {
            Some(serde_json::from_value(c.payload.clone()).map_err(storage)?)
        } else { None };
        let diagnostic_expiry = if c.command_type == core::mount_layout::CONSUME {
            let d = core::current(&SqlReader(&self.connection))?
                .ok_or_else(|| storage("no diagnostic allocation"))?;
            Some(
                d.allocation
                    .valid_until_unix_seconds
                    .min(core::mount_layout::UNTIL),
            )
        } else {
            None
        };
        let selection = if c.command_type == core::CONSUME {
            let q: core::Consume = serde_json::from_value(c.payload.clone()).map_err(storage)?;
            let d = core::current(&SqlReader(&self.connection))?
                .ok_or_else(|| LabError::Conflict("setup allocation absent".into()))?;
            Some((d.selection(q.step)?, d.allocation.valid_until_unix_seconds))
        } else if c.command_type == core::root_recovery::CONSUME {
            let q: core::Consume = serde_json::from_value(c.payload.clone()).map_err(storage)?;
            let d = core::current(&SqlReader(&self.connection))?
                .ok_or_else(|| LabError::Conflict("root recovery allocation absent".into()))?;
            Some((
                core::root_recovery::selection(&d, q.step)?,
                d.allocation.valid_until_unix_seconds,
            ))
        } else if c.command_type == core::recovery::CONSUME {
            let d = core::current(&SqlReader(&self.connection))?.ok_or_else(|| {
                LabError::Conflict("OLMo seed recovery requires its allocation".into())
            })?;
            Some((
                core::recovery::selection(&d)?,
                d.allocation.valid_until_unix_seconds,
            ))
        } else {
            None
        };
        let (receipt, fresh) = self.commit_bound_model(
            c,
            None,
            None,
            Some(&lab_core::execution::Evidence::OlmoSetupOwner),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )?;
        let fresh_handoff = if fresh {
            if c.command_type == core::bound_workspace::CONSUME {
                Some(bound_workspace::handoff(c, &receipt))
            } else if c.command_type == core::marker_observation::CONSUME {
                Some(marker_observation::handoff(c, &receipt))
            } else if c.command_type == core::public_workspace::CONSUME {
                Some(public_workspace::handoff(c,&receipt))
            } else if c.command_type == core::paired_volume::CONSUME {
                Some(paired_volume::handoff(&c.payload["release"], &receipt))
            } else if let Some(q) = marker_request {
                Some(volume_markers::handoff(&q, &receipt))
            } else if let Some(until) = diagnostic_expiry {
                Some(
                    json!({"schema":"olmo-mount-layout-handoff/1","generation":core::mount_layout::GENERATION,
                    "consumption_command_id":receipt.command_id,"consumption_head":receipt.head,"consumption_sequence":receipt.sequence,
                    "request_sha256":core::mount_layout::REQUEST_SHA,"guest_sha256":core::mount_layout::GUEST_SHA,
                    "reservation_nano_usd":core::CPU_EACH,"execution_id":core::mount_layout::EXECUTION,"attempt_id":core::mount_layout::CONSUME_ID,
                    "valid_until_unix_seconds":until,"maximum_provider_starts":1}),
                )
            } else {
                selection.map(|(selection, until)| {
                json!({"valid_until_unix_seconds":until,"consumption_command_id":receipt.command_id,
            "consumption_head":receipt.head,"selection":selection})
            })
            }
        } else {
            None
        };
        Ok(Response {
            receipt,
            fresh_handoff,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lab_core::{canonical_bytes, execution::Evidence, olmo_setup_effect::WORKSPACE_SHA};
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeMap,
        time::{SystemTime, UNIX_EPOCH},
    };

    pub(super) fn cmd(store: &Store, id: &str, kind: &str, data: Value, keys: &[&str]) -> Envelope {
        let mut preconditions = BTreeMap::new();
        for k in keys {
            preconditions.insert(
                k.to_string(),
                store.entity(k).unwrap().map_or(0, |e| e.version),
            );
        }
        Envelope {
            schema_version: 2,
            command_id: id.into(),
            command_type: kind.into(),
            payload: data,
            expected_head: Some(store.info().unwrap().head),
            preconditions,
        }
    }
    pub(super) fn funded(store: &mut Store, cap: i64) -> String {
        let doc = json!({"schema_version":1,"budget_id":"legacy","ceiling_nano_usd":cap,"released_nano_usd":cap});
        let sha = store
            .artifacts
            .put(&canonical_bytes(&doc).unwrap())
            .unwrap()
            .sha256;
        let c = cmd(
            store,
            "fund",
            "authority.install",
            json!({"budget_id":"legacy","approval_sha256":sha}),
            &["budget:legacy"],
        );
        store
            .execute_bound(
                &c,
                None,
                None,
                Some(&Evidence::Approval {
                    approval_sha256: sha.clone(),
                    document: serde_json::from_value(doc).unwrap(),
                }),
            )
            .unwrap();
        let c = cmd(
            store,
            "resume",
            "lab.pause",
            json!({"paused":false}),
            &["lab:control"],
        );
        store.execute(&c).unwrap();
        sha
    }
    pub(super) fn allocate(store: &Store, sha: &str) -> Envelope {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        cmd(
            store,
            "allocate",
            core::ALLOCATE,
            json!({"scope_sha256":core::SCOPE,"generation":"setup-test",
            "budget_approval_sha256":sha,"app_observation_id":"generated-app","image_observation_id":"generated-image",
            "app_id":"ap-test","image_id":"im-test","valid_from_unix_seconds":now-10,"valid_until_unix_seconds":now+86400}),
            &["budget:legacy", "lab:control", core::KEY],
        )
    }
    fn consume(store: &Store, id: &str, step: Step) -> Envelope {
        let selected = store.olmo_setup_selection(step).unwrap();
        cmd(
            store,
            id,
            core::CONSUME,
            json!({"step":step,"selection_sha256":selected["selection_sha256"]}),
            &[core::KEY, "lab:control"],
        )
    }
    pub(super) fn reserve(store: &Store) -> i128 {
        lab_core::execution::budget(&SqlReader(&store.connection), "legacy")
            .unwrap()
            .1
            .totals
            .reserved_nano_usd
            .get()
    }
    #[test]
    fn mount_layout_at_partial_1404_starts_once_and_collects_after_pause() {
        use lab_core::olmo_setup::mount_layout as diag;
        let original: Value = serde_json::from_str(include_str!(
            "../../lab-core/tests/fixtures/olmo_mount_layout_sdk_v1.json"
        ))
        .unwrap();
        for scenario in ["success", "failure"] {
            let tmp = tempfile::tempdir().unwrap();
            let mut s = Store::create(&tmp.path().join("lab.sqlite3"), diag::GENERATION).unwrap();
            let sha = funded(&mut s, 30_000_000_000);
            let mut alloc = allocate(&s, &sha);
            alloc.payload["generation"] = json!(diag::GENERATION);
            s.commit_olmo_setup(&alloc).unwrap();
            let mut data = core::current(&SqlReader(&s.connection)).unwrap().unwrap();
            let action = |step| core::Action {
                step,
                consumption_command_id: "generated".into(),
                selection_sha256: "f".repeat(64),
                operator_result_sha256: None,
                unresolved_note: Some(core::UnresolvedReason::IncompleteObservation),
                sandbox_id: None,
                task_id: None,
            };
            data.actions = core::STAGES[..5].iter().map(|s| action(*s)).collect();
            data.root_recovery = Some(core::root_recovery::Recovery {
                opening_head: "e".repeat(64),
                prepare: action(Step::Prepare),
                ledger: data.prepare.clone(),
            });
            // Generated, scoped SQLite state at a known predecessor. No claim about
            // the preceding 1,404 events, external storage, or an actual provider.
            let tx = s.connection.transaction().unwrap();
            tx.execute("INSERT INTO events(sequence,command_id,request_hash,previous_head,event_json,head) VALUES(1404,'olmo-setup-root-window-close-01','fixture','prior','{}',?1)",[diag::CLOSED]).unwrap();
            tx.execute("INSERT INTO command_receipts(command_id,request_hash,sequence,head,outcome_json) VALUES('olmo-setup-root-window-close-01','fixture',1404,?1,'{}')",[diag::CLOSED]).unwrap();
            tx.execute(
                "UPDATE entities SET version=15,data_json=?1,updated_sequence=1404 WHERE key=?2",
                params![serde_json::to_string(&data).unwrap(), core::KEY],
            )
            .unwrap();
            tx.execute("UPDATE entities SET version=276,data_json='{\"paused\":true}',updated_sequence=1404 WHERE key='lab:control'",[]).unwrap();
            tx.execute(
                "UPDATE store_meta SET sequence=1404,head=?1 WHERE singleton=1",
                [diag::CLOSED],
            )
            .unwrap();
            tx.commit().unwrap();
            let three = ["lab:control", "budget:legacy", core::KEY];
            let payload =
                json!({"request_sha256":diag::REQUEST_SHA,"guest_sha256":diag::GUEST_SHA});
            assert!(s
                .supervised_olmo_setup(&cmd(
                    &s,
                    diag::CONSUME_ID,
                    diag::CONSUME,
                    payload.clone(),
                    &three
                ))
                .is_err());
            let open = cmd(
                &s,
                diag::OPEN,
                "lab.pause",
                json!({"paused":false}),
                &["lab:control"],
            );
            s.execute(&open).unwrap();
            let c = cmd(&s, diag::CONSUME_ID, diag::CONSUME, payload, &three);
            let before = reserve(&s);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            if now >= diag::UNTIL {
                assert!(s.supervised_olmo_setup(&c).is_err());
                assert_eq!(reserve(&s), before);
                continue;
            }
            let first = s.supervised_olmo_setup(&c).unwrap();
            assert_eq!(first.receipt.sequence, 1406);
            assert_eq!(
                first.fresh_handoff.unwrap()["reservation_nano_usd"],
                core::CPU_EACH
            );
            assert_eq!(reserve(&s) - before, i128::from(core::CPU_EACH));
            let replay = s.supervised_olmo_setup(&c).unwrap();
            assert_eq!(replay.receipt, first.receipt);
            assert!(replay.fresh_handoff.is_none());
            let h = first.receipt.head;
            let close = cmd(
                &s,
                diag::CLOSE,
                "lab.pause",
                json!({"paused":true}),
                &["lab:control"],
            );
            s.execute(&close).unwrap();
            let note = cmd(
                &s,
                diag::NOTE_ID,
                diag::NOTE,
                json!({"consumption_head":h,"reason":"incomplete_observation"}),
                &three,
            );
            s.supervised_olmo_setup(&note).unwrap();
            assert_eq!(
                s.olmo_mount_layout_progress().unwrap()["status"],
                "uncertain"
            );
            let mut o = original[scenario].clone();
            o["consumption_head"] = json!(h);
            let obs = cmd(
                &s,
                diag::OBSERVE_ID,
                diag::OBSERVE,
                json!({"consumption_head":h,"original":o}),
                &three,
            );
            let terminal = s.supervised_olmo_setup(&obs).unwrap();
            assert!(terminal.fresh_handoff.is_none());
            let p = s.olmo_mount_layout_progress().unwrap();
            assert_eq!(p["status"], "terminal_recorded");
            assert_eq!(p["paused"], true);
            assert_eq!(p["held_nano_usd"], 5_000_000);
            assert_eq!(p["settled_nano_usd"], 0);
            assert_eq!(p["success"], scenario == "success");
            assert_eq!(p["sandbox_id"], "sb-fixture");
            assert_eq!(reserve(&s) - before, i128::from(core::CPU_EACH));
            let mut after = core::current(&SqlReader(&s.connection)).unwrap().unwrap();
            after.mount_layout = None;
            assert_eq!(
                serde_json::to_value(after).unwrap(),
                serde_json::to_value(data).unwrap()
            );
        }
    }
    #[test]
    fn original_import_missing_and_insufficient_funds_do_not_allocate() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&tmp.path().join("setup.db"), "setup-test").unwrap();
        let sha = funded(&mut store, core::STORAGE + 2 * core::CPU_EACH - 1);
        let c = allocate(&store, &sha);
        assert!(store.execute(&c).is_err());
        assert!(store.supervised_olmo_setup(&c).is_err());
        assert!(store.commit_olmo_setup(&c).is_err());
        assert_eq!(reserve(&store), 0);
        assert!(store.entity(core::KEY).unwrap().is_none());
        store.verify().unwrap();
    }
    #[test]
    fn committed_handoff_cannot_be_issued_twice_and_storage_survives_observation() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("setup.db");
        let mut store = Store::create(&path, "setup-test").unwrap();
        let sha = funded(&mut store, 30_000_000_000);
        let c = allocate(&store, &sha);
        assert!(store.supervised_olmo_setup(&c).is_err()); // No real Modal import in this isolated fixture.
        store.commit_olmo_setup(&c).unwrap(); // Exercise the exact post-verification commit.
        assert_eq!(reserve(&store), 11_010_000_000);
        assert!(store.commit_olmo_setup(&allocate(&store, &sha)).is_err());
        let start = consume(&store, "one", Step::CreateAssets);
        let first = store.commit_olmo_setup(&start).unwrap();
        let selection = first.fresh_handoff.unwrap()["selection"].clone();
        let replay = store.supervised_olmo_setup(&start).unwrap();
        assert_eq!(first.receipt.head, replay.receipt.head);
        assert!(replay.fresh_handoff.is_none());
        assert!(store
            .commit_olmo_setup(&consume(&store, "duplicate", Step::CreateAssets))
            .is_err());
        assert!(store
            .commit_olmo_setup(&consume(&store, "premature", Step::CreateScratch))
            .is_err());
        let note = cmd(
            &store,
            "lost",
            core::NOTE,
            json!({"step":"create_assets","consumption_command_id":"one","reason":"lost_acknowledgement"}),
            &[core::KEY],
        );
        store.supervised_olmo_setup(&note).unwrap();
        assert!(store
            .commit_olmo_setup(&consume(&store, "after-lost", Step::CreateAssets))
            .is_err());
        let unresolved = store.olmo_setup_progress().unwrap();
        assert_eq!(unresolved["paused"], false);
        assert_eq!(unresolved["setup"]["verified_steps"], 0);
        assert_eq!(
            unresolved["setup"]["steps"][0],
            json!({
                "step":"create_assets", "original":"unresolved", "recovery":null, "verified_via":null
            })
        );
        let d = core::current(&SqlReader(&store.connection))
            .unwrap()
            .unwrap();
        assert_eq!(d.storage.status(), lab_accounting::Status::Uncertain);
        assert_eq!(d.actions[0].operator_result_sha256, None);
        let pause = cmd(
            &store,
            "stop",
            "lab.pause",
            json!({"paused":true}),
            &["lab:control"],
        );
        store.execute(&pause).unwrap();
        let name = b"research-lab-olmo-assets-v1";
        let mut lookup = vec![10, name.len() as u8];
        lookup.extend_from_slice(name);
        lookup.extend_from_slice(b"\x1a\x04main\x30\x02");
        let rpc = |hash: Value| {
            json!({"method":"VolumeGetOrCreate","request_sha256":hash,
            "response_sha256":"8".repeat(64),"volume_id":"vo-fixture","version":2})
        };
        let original = json!({"schema":"olmo-supervised-setup-result/1","selection_sha256":start.payload["selection_sha256"],
            "workspace_name":lab_core::operator_identity::FIXTURE_PROFILE,"workspace_id_sha256":WORKSPACE_SHA,"evidence":{"volume_id":"vo-fixture",
                "create":rpc(selection["operation"]["request_sha256"].clone()),
                "lookup":rpc(json!(format!("{:x}",Sha256::digest(lookup))))}});
        let obs = cmd(
            &store,
            "observed",
            core::OBSERVE,
            json!({"step":"create_assets","consumption_command_id":"one","original":original}),
            &[core::KEY],
        );
        store.supervised_olmo_setup(&obs).unwrap(); // Collection remains possible while paused.
        let recovered = store.olmo_setup_progress().unwrap();
        assert_eq!(recovered["paused"], true);
        assert_eq!(recovered["setup"]["verified_steps"], 1);
        assert_eq!(recovered["setup"]["steps"][0]["verified_via"], "original");
        assert_eq!(
            recovered["setup"]["obligations"][0]["held_nano_usd"],
            core::STORAGE.to_string()
        );
        assert_eq!(reserve(&store), 11_010_000_000);
        assert_eq!(
            store.entity(core::KEY).unwrap().unwrap().data["volume_ids"]["assets"],
            "vo-fixture"
        );
        assert!(store
            .commit_olmo_setup(&consume(&store, "paused", Step::CreateScratch))
            .is_err());
        verify_connection(
            &store.connection,
            &store.artifacts,
            &store.private_artifacts,
            &store.private_archives,
        )
        .unwrap();
        drop(store);
        // Production reopen must not promote our generated post-verification fixture to a real import.
        assert!(Store::open(&path, "setup-test").is_err());
    }

    #[test]
    fn all_six_generated_sdk_projections_leave_three_financial_obligations_held() {
        let cases: Vec<Value> = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_setup_generated_effects_v1.json"
        ))
        .unwrap();
        assert_eq!(cases.len(), 6);
        let tmp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&tmp.path().join("six.db"), "setup-test").unwrap();
        let sha = funded(&mut store, 30_000_000_000);
        let mut alloc = allocate(&store, &sha);
        alloc.payload["app_id"] = cases[0]["context"]["app_id"].clone();
        alloc.payload["image_id"] = cases[0]["context"]["image_id"].clone();
        store.commit_olmo_setup(&alloc).unwrap();
        for (case, step) in cases.iter().zip(core::STAGES) {
            let output = store.olmo_setup_selection(step).unwrap();
            assert_eq!(output["selection"], case["selection"]);
            let id = format!("consume-{}", step.label());
            let c = consume(&store, &id, step);
            assert!(store.commit_olmo_setup(&c).unwrap().fresh_handoff.is_some());
            let obs = cmd(
                &store,
                &format!("observe-{}", step.label()),
                core::OBSERVE,
                json!({
                "step":step,"consumption_command_id":id,"original":case["result"]}),
                &[core::KEY],
            );
            store.supervised_olmo_setup(&obs).unwrap();
            assert_eq!(reserve(&store), 11_010_000_000);
        }
        let d = core::current(&SqlReader(&store.connection))
            .unwrap()
            .unwrap();
        assert_eq!(d.actions.len(), 6);
        assert_ne!(d.actions[4].sandbox_id, d.actions[5].sandbox_id);
        assert_eq!(d.storage.status(), lab_accounting::Status::Uncertain);
        for ledger in [&d.storage, &d.prepare, &d.verify] {
            assert!(!ledger.attempts()[0].settled());
            assert_eq!(ledger.settled_spend().get(), 0);
        }
        let info = store.info().unwrap();
        let changes = store.connection.total_changes();
        let before = reserve(&store);
        let view = store.olmo_setup_progress().unwrap();
        assert_eq!(view["sequence"], info.sequence);
        assert_eq!(view["head"], info.head);
        assert_eq!(view["generation"], info.generation);
        assert_eq!(view["setup"]["verified_steps"], 6);
        assert_eq!(view["setup"]["total_steps"], 6);
        for (row, step) in view["setup"]["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(core::STAGES)
        {
            assert_eq!(
                row,
                &json!({"step":step, "original":"observed", "recovery":null, "verified_via":"original"})
            );
        }
        let obligations = view["setup"]["obligations"].as_array().unwrap();
        assert_eq!(obligations.len(), 3);
        for (row, (role, amount, status, reconcile)) in obligations.iter().zip([
            ("storage", core::STORAGE, "uncertain", true),
            ("prepare", core::CPU_EACH, "completed", false),
            ("verify", core::CPU_EACH, "completed", false),
        ]) {
            assert_eq!(
                row,
                &json!({"role":role, "held_nano_usd":amount.to_string(),
                "settled_nano_usd":"0","status":status,"needs_reconciliation":reconcile})
            );
        }
        assert_eq!(store.olmo_setup_progress().unwrap(), view);
        assert_eq!(store.info().unwrap(), info);
        assert_eq!(reserve(&store), before);
        assert_eq!(store.connection.total_changes(), changes);
        verify_connection(
            &store.connection,
            &store.artifacts,
            &store.private_artifacts,
            &store.private_archives,
        )
        .unwrap();
    }
}

#[cfg(test)]
#[path = "olmo_setup_root_store_test.rs"]
mod root_store_test;
