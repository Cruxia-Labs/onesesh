//! Offline preparation of one CPU calibration ticket for a supervised service.
//! A release must pin the ticket digest independently. HTTP input cannot install a
//! ticket. These checks supplement the usual scope, authority and custody checks.
use crate::{
    canonical_bytes, conflict, execution::ResourceClass, request_hash, validate_digest,
    validate_envelope, validate_id, Envelope, LabError, StateReader,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub decision_sha256: String,
    pub generation: String,
    pub investigation_id: String,
    pub plan_sha256: String,
    pub budget_id: String,
    pub scope_id: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub reservation_nano_usd: i64,
    /// Headroom after obligations tracked outside the Rust budget.
    pub unprovisioned_nano_usd: i64,
    pub prior_native_attempt: String,
    pub native_version_before_claim: u64,
    pub budget_version_before_submit: u64,
    pub imported_cpu_sha256: String,
    pub policy_id: String,
    pub policy_pointer_version: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Submit,
    Claim,
    ConsumeStart,
}

impl Stage {
    pub fn from_command(c: &Envelope) -> Result<Self, LabError> {
        match c.command_type.as_str() {
            "execution.submit" => Ok(Self::Submit),
            "attempt.claim" => Ok(Self::Claim),
            "attempt.consume_start" => Ok(Self::ConsumeStart),
            _ => Err(conflict("command outside calibration ticket")),
        }
    }
}
pub(crate) fn check_start_marker(marker:&crate::Entity,pin:&str,request:&str,attempt:&str)->Result<(),LabError>{
    let mut expected=json!({"attempt_id":attempt,"ticket_sha256":pin,"request_hash":request});
    if let Some(source)=marker.data.get("source_sha256"){
        validate_digest(source.as_str().ok_or_else(||conflict("calibration source hash is not text"))?)?;
        expected["source_sha256"]=source.clone();
    }
    check(marker.kind=="calibration_ticket_use" && marker.version==1 && marker.data==expected)
}

pub(crate) struct CheckedSlot {
    attempt_id: String,
    pub(crate) request_hash: String,
}
impl CheckedSlot {
    pub(crate) fn limit(
        &self,
        attempt: &str,
        class: ResourceClass,
        ordinary: usize,
    ) -> Result<usize, LabError> {
        check(self.attempt_id == attempt && class == ResourceClass::Cpu && ordinary == 2)?;
        Ok(ordinary + 1)
    }
}
/// Require both halves of the selection even when an ordinary CPU slot opens.
/// A selected ticket cannot lend its exception to a legacy or unbound effect.
pub(crate) fn check_selected_effect(
    effect: Option<&crate::activation::Effect>,
    selected: bool,
) -> Result<(), LabError> {
    check(
        matches!(
            effect,
            Some(crate::activation::Effect::CatechismCalibration { .. })
        ) == selected,
    )
}
fn check(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(conflict("CPU calibration ticket or occupancy differs"))
    }
}

impl Ticket {
    pub(crate) fn verify_command(
        &self,
        pin: &str,
        generation: &str,
        cmd: &Envelope,
        reader: &impl StateReader,
    ) -> Result<CheckedSlot, LabError> {
        let stage = Stage::from_command(cmd)?;
        let request_hash = self.verify(pin, generation, stage, cmd, reader)?;
        Ok(CheckedSlot {
            attempt_id: self.attempt_id.clone(),
            request_hash,
        })
    }

    pub fn digest(&self) -> Result<String, LabError> {
        let raw = canonical_bytes(
            &json!({"schema":"supervised-cpu-calibration-ticket/1","ticket":self}),
        )?;
        Ok(format!("{:x}", Sha256::digest(raw)))
    }

    pub(crate) fn validate(&self) -> Result<(), LabError> {
        for pin in [
            &self.decision_sha256,
            &self.plan_sha256,
            &self.specification_sha256,
            &self.instrument_sha256,
            &self.request_sha256,
            &self.imported_cpu_sha256,
        ] {
            validate_digest(pin)?;
        }
        for id in [
            &self.generation,
            &self.investigation_id,
            &self.budget_id,
            &self.scope_id,
            &self.execution_id,
            &self.attempt_id,
            &self.worker_id,
            &self.prior_native_attempt,
            &self.policy_id,
        ] {
            validate_id(id)?;
        }
        check(
            self.reservation_nano_usd > 0
                && self.reservation_nano_usd <= 5_000_000_000
                && self.reservation_nano_usd <= self.unprovisioned_nano_usd
                && self.budget_version_before_submit > 0
                && self.native_version_before_claim > 0
                && self.policy_pointer_version > 0
                && self.prior_native_attempt != self.attempt_id,
        )
    }

    /// Prepare the normal v2 wire request with a stable identity. The caller
    /// supplies freshly read scope/grant/budget/ownership version preconditions.
    pub fn prepare(
        &self,
        stage: Stage,
        versions: BTreeMap<String, u64>,
    ) -> Result<Envelope, LabError> {
        self.validate()?;
        let (verb, payload, suffix) = match stage {
            Stage::Submit => (
                "execution.submit",
                json!({
                    "scope_id":self.scope_id,"execution_id":self.execution_id,"attempt_id":self.attempt_id,
                    "specification_sha256":self.specification_sha256,"instrument_sha256":self.instrument_sha256,
                    "request_sha256":self.request_sha256,"resource_class":"cpu",
                    "reservation_nano_usd":self.reservation_nano_usd,"replication_of":null
                }),
                "submit",
            ),
            Stage::Claim | Stage::ConsumeStart => {
                let (verb, suffix) = if stage == Stage::Claim {
                    ("attempt.claim", "claim")
                } else {
                    ("attempt.consume_start", "start")
                };
                (
                    verb,
                    json!({"attempt_id":self.attempt_id,"worker_id":self.worker_id}),
                    suffix,
                )
            }
        };
        let cmd = Envelope {
            schema_version: 2,
            command_id: format!("calibration-{}-{suffix}", self.digest()?),
            expected_head: None,
            preconditions: versions,
            command_type: verb.into(),
            payload,
        };
        validate_envelope(&cmd)?;
        Ok(cmd)
    }

    fn check_execution(&self, run: &crate::Entity, reader: &impl StateReader) -> Result<(), LabError> {
        let first = if run.data["first_attempt_id"] == self.attempt_id {
            self.attempt_id.clone()
        } else {
            let binding = crate::calibration_replacement::retained(reader, &self.attempt_id)?
                .ok_or_else(|| conflict("missing calibration replacement ownership"))?;
            check(binding.selection.replacement_ticket_sha256 == self.digest()?
                && binding.execution_id == self.execution_id)?;
            binding.original_attempt_id
        };
        for (field, expected) in [
            ("investigation_id", &self.investigation_id),
            ("scope_id", &self.scope_id),
            ("current_attempt_id", &self.attempt_id),
            ("first_attempt_id", &first),
            ("budget_id", &self.budget_id),
            ("plan_sha256", &self.plan_sha256),
            ("specification_sha256", &self.specification_sha256),
            ("instrument_sha256", &self.instrument_sha256),
            ("request_sha256", &self.request_sha256),
        ] {
            check(run.data[field].as_str() == Some(expected.as_str()))?;
        }
        check(
            run.data["resource_class"] == "cpu"
                && run.data["reservation_nano_usd"] == self.reservation_nano_usd,
        )
    }

    pub(crate) fn check_capacity(&self, state: &impl StateReader, claimed: bool) -> Result<u64, LabError> {
        let entity = |key: &str| {
            state
                .entity(key)?
                .ok_or_else(|| conflict("missing current CPU binding"))
        };
        let pointer = entity("operating_policy_current:active")?;
        let policy = entity(&format!("operating_policy:{}", self.policy_id))?;
        let native = entity("resource_capacity:cpu")?;
        let imported = entity("imported_capacity:cpu")?;
        let imported_sha = format!("{:x}", Sha256::digest(canonical_bytes(&imported.data)?));
        check(
            pointer.version == self.policy_pointer_version
                && pointer.data == json!({"policy_id":self.policy_id})
                && policy.version == 1
                && policy.data["maximum_cpu_jobs"] == 2
                && imported.version == 1
                && imported_sha == self.imported_cpu_sha256
                && imported.data["resource_class"] == "cpu"
                && imported.data["active_obligation_ids"]
                    .as_array()
                    .is_some_and(|ids| ids.len() == 1),
        )?;
        let mut expected = vec![self.prior_native_attempt.as_str()];
        let mut native_version = self.native_version_before_claim;
        if claimed {
            expected.push(&self.attempt_id);
            expected.sort_unstable();
            native_version = native_version
                .checked_add(1)
                .ok_or_else(|| conflict("CPU version exhausted"))?;
        }
        check(
            native.version == native_version
                && native.data
                    == json!({
                        "active_attempt_ids":expected, "resource_class":ResourceClass::Cpu
                    }),
        )?;
        Ok(native_version)
    }

    /// Verify the retained consumption identity and the exact current CPU exception.
    /// This is a read inside the subsequent dispatch boundary, never a second permit.
    pub(crate) fn retained_start(
        &self,
        pin: &str,
        generation: &str,
        consume: &Envelope,
        state: &impl StateReader,
    ) -> Result<CheckedSlot, LabError> {
        check(
            self.digest()? == pin
                && generation == self.generation
                && self.prepare(Stage::ConsumeStart, consume.preconditions.clone())? == *consume,
        )?;
        self.check_capacity(state, true)?;
        let hash = request_hash(consume)?;
        let marker = state
            .entity(&format!("calibration_ticket_use:{}", consume.command_id))?
            .ok_or_else(|| conflict("retained CPU consumption proof unavailable"))?;
        check_start_marker(&marker,pin,&hash,&self.attempt_id)?;
        let attempt = state
            .entity(&format!("attempt:{}", self.attempt_id))?
            .ok_or_else(|| conflict("consumed CPU attempt unavailable"))?;
        check(
            attempt.data["execution_id"] == self.execution_id
                && attempt.data["consumption_command_id"] == consume.command_id
                && attempt.data["worker_id"] == self.worker_id
                && attempt.data["status"] == "start_consumed",
        )?;
        let run = state
            .entity(&format!("execution:{}", self.execution_id))?
            .ok_or_else(|| conflict("calibration execution unavailable"))?;
        self.check_execution(&run, state)?;
        Ok(CheckedSlot {
            attempt_id: self.attempt_id.clone(),
            request_hash: hash,
        })
    }

    /// Check a proposed command against a release-pinned ticket and the exact
    /// pre-existing CPU holds. A different attempt cannot inherit this exception.
    /// Returns the verified wire hash for the ordinary receipt lookup.
    pub fn verify(
        &self,
        pinned: &str,
        generation: &str,
        stage: Stage,
        cmd: &Envelope,
        state: &impl StateReader,
    ) -> Result<String, LabError> {
        check(
            self.digest()? == pinned
                && generation == self.generation
                && self.prepare(stage, cmd.preconditions.clone())? == *cmd,
        )?;
        let entity = |id: &str| {
            state
                .entity(id)?
                .ok_or_else(|| conflict("calibration binding unavailable"))
        };
        let native_version = self.check_capacity(state, stage == Stage::ConsumeStart)?;
        check(
            cmd.preconditions.get("resource_capacity:cpu") == Some(&native_version)
                && cmd.preconditions.get("imported_capacity:cpu") == Some(&1)
                && cmd.preconditions.get("operating_policy_current:active")
                    == Some(&self.policy_pointer_version),
        )?;
        // The rollback-free reader must expose current versions. Missing rows count
        // as zero only for this ordinary command precondition convention.
        for (key, expected) in &cmd.preconditions {
            check(state.entity(key)?.map_or(0, |row| row.version) == *expected)?;
        }
        if stage == Stage::Submit {
            let scope = entity(&format!("execution_scope:{}", self.scope_id))?;
            let budget_key = format!("budget:{}", self.budget_id);
            check(
                entity(&budget_key)?.version == self.budget_version_before_submit
                    && cmd.preconditions.get(&budget_key)
                        == Some(&self.budget_version_before_submit)
                    && cmd.preconditions.get(&scope.key) == Some(&scope.version)
                    && cmd
                        .preconditions
                        .get(&format!("execution:{}", self.execution_id))
                        == Some(&0)
                    && cmd
                        .preconditions
                        .get(&format!("attempt:{}", self.attempt_id))
                        == Some(&0),
            )?;
            check(
                scope.data["document"]["investigation_id"] == self.investigation_id
                    && scope.data["document"]["budget_id"] == self.budget_id
                    && scope.data["document"]["plan_sha256"] == self.plan_sha256,
            )?;
        } else {
            let run = entity(&format!("execution:{}", self.execution_id))?;
            let attempt = entity(&format!("attempt:{}", self.attempt_id))?;
            let bound_worker = if stage == Stage::Claim {
                None
            } else {
                Some(self.worker_id.as_str())
            };
            let status = if stage == Stage::Claim {
                "queued"
            } else {
                "dispatching"
            };
            check(
                attempt.data["attempt_id"] == self.attempt_id
                    && attempt.data["execution_id"] == self.execution_id
                    && attempt.data["status"] == status
                    && attempt.data["worker_id"].as_str() == bound_worker
                    && attempt
                        .data
                        .get("consumption_command_id")
                        .is_some_and(|v| v.is_null())
                    && cmd.preconditions.get(&attempt.key) == Some(&attempt.version),
            )?;
            self.check_execution(&run, state)?;
        }
        request_hash(cmd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Entity;

    #[test]
    fn start_marker_validates_source_and_keeps_legacy_receipts() {
        let expected = json!({"attempt_id":"attempt", "ticket_sha256":"ticket", "request_hash":"request"});
        let mut marker=crate::created("calibration_ticket_use","one",expected.clone());
        check_start_marker(&marker,"ticket","request","attempt").unwrap();
        marker.data["source_sha256"]=json!("e".repeat(64));
        check_start_marker(&marker,"ticket","request","attempt").unwrap();
        assert!(check_start_marker(&marker,"ticket","request","different").is_err());
        marker.data["extra"]=json!(true);
        assert!(check_start_marker(&marker,"ticket","request","attempt").is_err());
        marker.data=expected;
        marker.data["source_sha256"]=json!("invalid");
        assert!(check_start_marker(&marker,"ticket","request","attempt").is_err());
    }
    struct Snapshot(BTreeMap<String, Entity>);
    impl StateReader for Snapshot {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.0.get(key).cloned())
        }
    }
    fn put(s: &mut Snapshot, key: &str, version: u64, data: serde_json::Value) {
        s.0.insert(
            key.into(),
            Entity {
                key: key.into(),
                kind: key.split(':').next().unwrap().into(),
                version,
                data,
            },
        );
    }
    fn example() -> (Ticket, Snapshot, BTreeMap<String, u64>) {
        let pin = "f".repeat(64);
        let imported =
            json!({"resource_class":"cpu","handoff_id":"original","active_obligation_ids":[pin]});
        let ticket = Ticket {
            decision_sha256: pin.clone(),
            generation: "test-generation".into(),
            investigation_id: "investigation-04".into(),
            plan_sha256: pin.clone(),
            budget_id: "legacy".into(),
            scope_id: "sensor".into(),
            execution_id: "calibration".into(),
            attempt_id: "selected".into(),
            worker_id: "sensor-cpu".into(),
            specification_sha256: "1".repeat(64),
            instrument_sha256: "2".repeat(64),
            request_sha256: "3".repeat(64),
            reservation_nano_usd: 1_000_000_000,
            unprovisioned_nano_usd: 2_290_771_426,
            prior_native_attempt: "unresolved-import".into(),
            native_version_before_claim: 74,
            budget_version_before_submit: 175,
            imported_cpu_sha256: format!(
                "{:x}",
                Sha256::digest(canonical_bytes(&imported).unwrap())
            ),
            policy_id: "preserved-policy".into(),
            policy_pointer_version: 51,
        };
        let mut s = Snapshot(BTreeMap::new());
        put(&mut s, "imported_capacity:cpu", 1, imported);
        put(
            &mut s,
            "resource_capacity:cpu",
            74,
            json!({"resource_class":"cpu","active_attempt_ids":["unresolved-import"]}),
        );
        put(
            &mut s,
            "operating_policy_current:active",
            51,
            json!({"policy_id":"preserved-policy"}),
        );
        put(
            &mut s,
            "operating_policy:preserved-policy",
            1,
            json!({"maximum_cpu_jobs":2}),
        );
        put(
            &mut s,
            "execution_scope:sensor",
            1,
            json!({"document":{"investigation_id":"investigation-04","budget_id":"legacy","plan_sha256":pin}}),
        );
        put(&mut s, "budget:legacy", 175, json!({}));
        let mut versions: BTreeMap<String, u64> =
            s.0.iter().map(|(k, e)| (k.clone(), e.version)).collect();
        versions.insert("execution:calibration".into(), 0);
        versions.insert("attempt:selected".into(), 0);
        (ticket, s, versions)
    }
    #[test]
    fn ordinary_admission_cannot_authorize_a_calibration_even_with_free_slots() {
        let calibration = crate::activation::Effect::CatechismCalibration { request_bytes: 1 };
        assert!(check_selected_effect(Some(&calibration), true).is_ok());
        assert!(check_selected_effect(Some(&calibration), false).is_err());
        assert!(check_selected_effect(None, true).is_err());
        assert!(check_selected_effect(None, false).is_ok());
    }
    #[test]
    fn submission_binds_current_allocation_and_original_command() {
        let (t, mut s, versions) = example();
        let pin = t.digest().unwrap();
        let mut c = t.prepare(Stage::Submit, versions).unwrap();
        let hash = t
            .verify(&pin, &t.generation, Stage::Submit, &c, &s)
            .unwrap();
        assert_eq!(
            hash,
            request_hash(&crate::decode_envelope(&serde_json::to_vec(&c).unwrap()).unwrap())
                .unwrap()
        );
        assert!(t
            .verify(&pin, "other-generation", Stage::Submit, &c, &s)
            .is_err());
        assert!(t
            .verify(&"0".repeat(64), &t.generation, Stage::Submit, &c, &s)
            .is_err());
        c.payload["replication_of"] = json!("repeat");
        assert!(t
            .verify(&pin, &t.generation, Stage::Submit, &c, &s)
            .is_err());
        c.payload["replication_of"] = serde_json::Value::Null;
        s.0.get_mut("budget:legacy").unwrap().version += 1;
        assert!(t
            .verify(&pin, &t.generation, Stage::Submit, &c, &s)
            .is_err());
    }
    #[test]
    fn higher_reservation_or_shared_policy_change_rejected() {
        let (mut t, mut s, versions) = example();
        t.reservation_nano_usd = t.unprovisioned_nano_usd + 1;
        assert!(t.prepare(Stage::Submit, versions.clone()).is_err());
        t.unprovisioned_nano_usd = 6_000_000_000;
        t.reservation_nano_usd = 5_000_000_001;
        assert!(t.prepare(Stage::Submit, versions.clone()).is_err());
        t.reservation_nano_usd = 1;
        let c = t.prepare(Stage::Submit, versions).unwrap();
        s.0.get_mut("operating_policy:preserved-policy")
            .unwrap()
            .data["maximum_cpu_jobs"] = json!(3);
        assert!(t
            .verify(&t.digest().unwrap(), &t.generation, Stage::Submit, &c, &s)
            .is_err());
    }
    #[test]
    fn claim_and_start_bind_the_same_execution_and_both_occupied_slots() {
        let (t, mut s, mut versions) = example();
        let pin = t.digest().unwrap();
        put(
            &mut s,
            "execution:calibration",
            1,
            json!({
                "investigation_id":t.investigation_id,"scope_id":t.scope_id,"budget_id":t.budget_id,
                "first_attempt_id":t.attempt_id,"current_attempt_id":t.attempt_id,"reservation_nano_usd":t.reservation_nano_usd,
                "plan_sha256":t.plan_sha256,"specification_sha256":t.specification_sha256,"instrument_sha256":t.instrument_sha256,
                "resource_class":"cpu","request_sha256":t.request_sha256
            }),
        );
        let mut attempt = json!({"attempt_id":"selected","execution_id":"calibration","status":"queued",
                                 "worker_id":null,"consumption_command_id":null});
        put(&mut s, "attempt:selected", 1, attempt.clone());
        versions.insert("attempt:selected".into(), 1);
        versions.insert("execution:calibration".into(), 1);
        let claim = t.prepare(Stage::Claim, versions.clone()).unwrap();
        assert!(t
            .verify(&pin, &t.generation, Stage::Claim, &claim, &s)
            .is_ok());
        let slot = t.verify_command(&pin, &t.generation, &claim, &s).unwrap();
        let check_claim = |attempt_id: &str, selected: Option<&CheckedSlot>, native: usize| {
            crate::execution::check_slot_capacity(
                native,
                1,
                2,
                ResourceClass::Cpu,
                attempt_id,
                true,
                selected,
            )
        };
        assert!(check_claim(&t.attempt_id, None, 1).is_err());
        assert!(check_claim(&t.attempt_id, Some(&slot), 1).is_ok());
        assert!(check_claim("other-attempt", Some(&slot), 1).is_err());
        assert!(check_claim(&t.attempt_id, Some(&slot), 2).is_err());
        assert!(crate::execution::check_slot_capacity(
            2,
            1,
            2,
            ResourceClass::Cpu,
            &t.attempt_id,
            false,
            Some(&slot)
        )
        .is_ok());
        assert!(crate::execution::check_slot_capacity(
            2,
            1,
            2,
            ResourceClass::Cpu,
            &t.attempt_id,
            false,
            None
        )
        .is_err());
        let mut changed = claim.clone();
        changed.payload["worker_id"] = json!("different");
        assert!(t
            .verify(&pin, &t.generation, Stage::Claim, &changed, &s)
            .is_err());
        let start = t.prepare(Stage::ConsumeStart, versions.clone()).unwrap();
        assert!(t
            .verify(&pin, &t.generation, Stage::ConsumeStart, &start, &s)
            .is_err());
        let row = s.0.get_mut("resource_capacity:cpu").unwrap();
        row.version += 1;
        row.data["active_attempt_ids"] = json!(["selected", "unresolved-import"]);
        versions.insert(row.key.clone(), row.version);
        attempt["status"] = json!("dispatching");
        attempt["worker_id"] = json!("sensor-cpu");
        put(&mut s, "attempt:selected", 2, attempt);
        versions.insert("attempt:selected".into(), 2);
        let start = t.prepare(Stage::ConsumeStart, versions).unwrap();
        assert!(t
            .verify(&pin, &t.generation, Stage::ConsumeStart, &start, &s)
            .is_ok());
        assert!(t
            .verify(&pin, &t.generation, Stage::Claim, &claim, &s)
            .is_err());
        // A consumed receipt cannot be converted to a fresh start. The separate
        // remote-send gate must bind it to this same generation and prior holds.
        assert!(t.retained_start(&pin, &t.generation, &start, &s).is_err());
        {
            let row = s.0.get_mut("attempt:selected").unwrap();
            row.version += 1;
            row.data["status"] = json!("start_consumed");
            row.data["consumption_command_id"] = json!(start.command_id);
        }
        let marker = format!("calibration_ticket_use:{}", start.command_id);
        let marker_data = json!({"ticket_sha256":pin, "request_hash":request_hash(&start).unwrap(), "attempt_id":t.attempt_id});
        put(&mut s, &marker, 1, marker_data.clone());
        let proof = t.retained_start(&pin, &t.generation, &start, &s).unwrap();
        assert_eq!(proof.limit("selected", ResourceClass::Cpu, 2).unwrap(), 3);
        assert!(proof.limit("other", ResourceClass::Cpu, 2).is_err());
        assert!(proof.limit("selected", ResourceClass::Gpu, 2).is_err());
        assert!(proof.limit("selected", ResourceClass::Cpu, 3).is_err());
        assert!(t.retained_start(&pin, "obsolete", &start, &s).is_err());
        s.0.get_mut(&marker).unwrap().data["request_hash"] = json!("0".repeat(64));
        assert!(t.retained_start(&pin, &t.generation, &start, &s).is_err());
        put(&mut s, &marker, 1, marker_data);
        s.0.get_mut("imported_capacity:cpu").unwrap().data["active_obligation_ids"] = json!([]);
        assert!(t.retained_start(&pin, &t.generation, &start, &s).is_err());
        assert!(t
            .verify(&pin, &t.generation, Stage::ConsumeStart, &start, &s)
            .is_err());
    }
}
