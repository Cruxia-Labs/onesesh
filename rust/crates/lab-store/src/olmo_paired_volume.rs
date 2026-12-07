//! Single issuance of a fixed application smoke to its authenticated supervisor.
use super::*;
use lab_core::olmo_setup::paired_volume as paired;

pub(super) fn handoff(release: &Value, receipt: &Receipt) -> Value {
    json!({"schema":"olmo-paired-volume-handoff/1","selection_sha256":release["selection_sha256"],
        "consumption_command_id":receipt.command_id,"consumption_head":receipt.head,
        "consumption_sequence":receipt.sequence,"reservation_nano_usd":paired::AMOUNT,
        "valid_until_unix_seconds":release["valid_until_unix_seconds"]})
}

impl Store {
    pub fn supervised_olmo_paired_volume(
        &mut self,
        c: &Envelope,
        release: &paired::Release,
    ) -> Result<Response, LabError> {
        validate_envelope(c)?;
        paired::validate(c)?;
        release.validate()?;
        if self.info()?.generation != core::mount_layout::GENERATION
            || self
                .receipt("olmo-corrected-storage-window-close-01")?
                .is_none_or(|q| {
                    q.sequence != 1416
                        || q.head != paired::ORIGIN
                        || q.request_hash != paired::ORIGIN_REQUEST
                        || q.outcome != json!({"entity_key":"lab:control","version":280})
                })
        {
            return Err(LabError::Conflict(
                "paired-volume diagnostic origin differs".into(),
            ));
        }
        if c.command_type == paired::CONSUME {
            if &paired::selected_release(c)? != release {
                return Err(LabError::Conflict(
                    "different selected paired-volume release".into(),
                ));
            }
        } else {
            let d = core::current(&SqlReader(&self.connection))?;
            if d.and_then(|v| v.paired_volume)
                .is_none_or(|v| &v.release != release)
                || self
                    .receipt(paired::CONSUME_ID)?
                    .is_none_or(|x| c.payload["consumption_head"] != x.head)
            {
                return Err(LabError::Conflict(
                    "paired-volume collection differs from the admitted ticket".into(),
                ));
            }
        }
        self.commit_olmo_setup(c)
    }

    pub fn olmo_paired_volume_progress(
        &self,
        release: &paired::Release,
    ) -> Result<Value, LabError> {
        release.validate()?;
        let info = self.info()?;
        let setup =
            core::current(&SqlReader(&self.connection))?.ok_or_else(|| storage("no OLMo setup"))?;
        let ctrl = self
            .entity("lab:control")?
            .ok_or_else(|| storage("no lab control"))?;
        let d = setup.paired_volume.as_ref();
        let receipt = self.receipt(paired::CONSUME_ID)?;
        if d.is_some() != receipt.is_some() || d.is_some_and(|x| &x.release != release) {
            return Err(storage("paired-volume selection and receipt disagree"));
        }
        let status = match d {
            None => "not_started",
            Some(v) if v.observation.is_some() => "observed",
            Some(v) if v.uncertain => "uncertain",
            _ => "consumed",
        };
        let amount = d
            .map(|x| lab_accounting::execution_contribution(&x.ledger))
            .transpose()
            .map_err(storage)?;
        Ok(
            json!({"schema":"olmo-paired-volume-progress/1","generation":info.generation,"sequence":info.sequence,
        "head":info.head,"paused":ctrl.data["paused"],"selection_sha256":release.selection_sha256,
        "status":status,"consumption_head":receipt.map(|q|q.head),
        "held_nano_usd":amount.as_ref().map_or(0,|x|x.reserved_nano_usd.get()).to_string(),
        "settled_nano_usd":amount.as_ref().map_or(0,|x|x.spent_nano_usd.get()).to_string(),
        "uncertain":d.is_some_and(|x|x.uncertain),"observation":d.and_then(|x|x.observation.as_ref())}),
        )
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tests::{allocate, cmd, funded, reserve};
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    pub(in super::super) fn fixture(cap: i64) -> (tempfile::TempDir, Store, paired::Release) {
        let tmp = tempfile::tempdir().unwrap();
        let mut db = Store::create(
            &tmp.path().join("generated.sqlite3"),
            core::mount_layout::GENERATION,
        )
        .unwrap();
        let sha = funded(&mut db, cap);
        let mut allocation = allocate(&db, &sha);
        allocation.payload["generation"] = json!(core::mount_layout::GENERATION);
        db.commit_olmo_setup(&allocation).unwrap();
        let ledger = lab_accounting::new_first_execution(
            "olmo-image-cpu-original".into(),
            "olmo-image-cpu-original-attempt".into(),
            lab_accounting::Money::new(lab_core::olmo_image_cpu::RESERVE).unwrap(),
        )
        .unwrap();
        let ledger = lab_accounting::project_first_start_consumed(
            &lab_accounting::project_first_claim(&ledger).unwrap(),
        )
        .unwrap();
        let image = lab_core::olmo_image_cpu::Data {
            collector_sha256: lab_core::olmo_image_cpu::collector_sha256(),
            ledger,
            observation: None,
        };
        let tx = db.connection.transaction().unwrap();
        let name = "olmo-corrected-storage-window-close-01";
        // Generated partial cut. This does not purport to reproduce the 1,416 originals.
        tx.execute("INSERT INTO events(sequence,command_id,request_hash,previous_head,event_json,head) VALUES(1416,?1,?2,'fixture',?3,?4)",
            params![name,paired::ORIGIN_REQUEST,json!({"command":{"type":"lab.pause"}}).to_string(),paired::ORIGIN]).unwrap();
        tx.execute("INSERT INTO command_receipts(command_id,request_hash,sequence,head,outcome_json) VALUES(?1,?2,1416,?3,?4)",
            params![name,paired::ORIGIN_REQUEST,paired::ORIGIN,json!({"entity_key":"lab:control","version":280}).to_string()]).unwrap();
        tx.execute("UPDATE entities SET version=280,data_json=?1,updated_sequence=1416 WHERE key='lab:control'",[json!({"paused":true}).to_string()]).unwrap();
        tx.execute("INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,?2,1,?3,1416)",params![lab_core::olmo_image_cpu::KEY,lab_core::olmo_image_cpu::KIND,serde_json::to_string(&image).unwrap()]).unwrap();
        tx.execute("UPDATE lab_control SET paused=1", []).unwrap();
        tx.execute(
            "UPDATE store_meta SET sequence=1416,head=?1 WHERE singleton=1",
            [paired::ORIGIN],
        )
        .unwrap();
        tx.commit().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        (
            tmp,
            db,
            paired::Release {
                schema: "olmo-paired-volume-release/1".into(),
                budget_approval_sha256: sha,
                selection_sha256: paired::SELECTION.into(),
                valid_from_unix_seconds: now - 20,
                valid_until_unix_seconds: now + 600,
            },
        )
    }

    pub(in super::super) fn claim(db: &Store, r: &paired::Release) -> Envelope {
        cmd(
            db,
            paired::CONSUME_ID,
            paired::CONSUME,
            json!({"release":r}),
            &[core::KEY, "budget:legacy", "lab:control"],
        )
    }

    pub(in super::super) fn observed(db: &Store, h: &str, release: &paired::Release) -> Envelope {
        let records = [
            "create",
            "seed",
            "seed_read",
            "writable_job",
            "writable_read",
            "readonly_job",
            "readonly_read",
            "delete",
            "delete_read",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, step)| json!({"step":step,"sha256":format!("{:064x}",i+1)}))
        .collect::<Vec<_>>();
        let original = json!({"schema":"olmo-paired-volume-observation/1","selection_sha256":release.selection_sha256,
            "journal_sha256":"f".repeat(64),"volume_id":"vo-0123456789abcdefghijkl","comparison":"readonly_denied",
            "cleanup":"deleted_verified","records":records});
        cmd(
            db,
            paired::OBSERVE_ID,
            paired::OBSERVE,
            json!({"consumption_head":h,"original":original}),
            &[core::KEY],
        )
    }

    #[test]
    fn paired_volume_single_reservation_survives_uncertain_outcome_and_authenticated_collection() {
        let (_tmp, mut db, r) = fixture(30_000_000_000);
        let initial = reserve(&db);
        let c = claim(&db, &r);
        assert!(db.execute(&c).is_err() && db.supervised_olmo_setup(&c).is_err());
        let before = db.olmo_paired_volume_progress(&r).unwrap();
        assert_eq!(before["paused"], true);
        assert_eq!(before["status"], "not_started");
        let first = db.supervised_olmo_paired_volume(&c, &r).unwrap();
        assert_eq!(first.receipt.sequence, 1417);
        assert_eq!(
            first.fresh_handoff.unwrap()["consumption_head"],
            first.receipt.head
        );
        assert_eq!(reserve(&db), initial + i128::from(paired::AMOUNT));
        let replay = db.supervised_olmo_paired_volume(&c, &r).unwrap();
        assert_eq!(replay.receipt.head, first.receipt.head);
        assert!(replay.fresh_handoff.is_none());
        let note = cmd(
            &db,
            paired::NOTE_ID,
            paired::NOTE,
            json!({"consumption_head":first.receipt.head,"reason":"incomplete_observation"}),
            &[core::KEY],
        );
        db.supervised_olmo_paired_volume(&note, &r).unwrap();
        assert_eq!(
            db.olmo_paired_volume_progress(&r).unwrap()["status"],
            "uncertain"
        );
        let obs = observed(&db, &first.receipt.head, &r);
        let mut crossed = obs.clone();
        crossed.payload["consumption_head"] = json!("a".repeat(64));
        assert!(db.supervised_olmo_paired_volume(&crossed, &r).is_err());
        let mut wrong = obs.clone();
        wrong.payload["original"]["selection_sha256"] = json!("e".repeat(64));
        assert!(db.supervised_olmo_paired_volume(&wrong, &r).is_err());
        let mut partial = obs.clone();
        partial.payload["original"]["records"]
            .as_array_mut()
            .unwrap()
            .remove(3);
        assert!(db.supervised_olmo_paired_volume(&partial, &r).is_err());
        let collection = db.supervised_olmo_paired_volume(&obs, &r).unwrap();
        assert!(collection.fresh_handoff.is_none());
        assert_eq!(collection.receipt.sequence, 1419);
        let state = db.olmo_paired_volume_progress(&r).unwrap();
        assert_eq!(state["status"], "observed");
        assert_eq!(state["uncertain"], false);
        assert_eq!(state["paused"], true);
        assert_eq!(state["held_nano_usd"], "200000000");
        assert_eq!(state["settled_nano_usd"], "0");
        assert_eq!(reserve(&db), initial + i128::from(paired::AMOUNT));
        assert_eq!(db.info().unwrap().sequence, 1419);
        assert_eq!(db.olmo_paired_volume_progress(&r).unwrap(), state);
        assert!(db
            .supervised_olmo_paired_volume(&c, &r)
            .unwrap()
            .fresh_handoff
            .is_none());
    }

    #[test]
    fn paired_volume_refuses_over_budget_expiry_wrong_selection_and_competing_identity() {
        for fault in ["budget", "expiry", "selection", "id", "origin"] {
            let cap = if fault == "budget" {
                core::STORAGE + 2 * core::CPU_EACH + paired::AMOUNT - 1
            } else {
                30_000_000_000
            };
            let (_tmp, mut db, mut r) = fixture(cap);
            if fault == "expiry" {
                r.valid_until_unix_seconds = r.valid_from_unix_seconds + 1;
            }
            if fault == "selection" {
                r.selection_sha256 = "a".repeat(64);
            }
            let mut c = claim(&db, &r);
            if fault == "id" {
                c.command_id = "extra-claim".into();
            }
            if fault == "origin" {
                c.expected_head = Some("1".repeat(64));
            }
            let before = reserve(&db);
            assert!(db.supervised_olmo_paired_volume(&c, &r).is_err(), "{fault}");
            assert_eq!(reserve(&db), before);
            assert_eq!(db.info().unwrap().sequence, 1416);
        }
    }
}
