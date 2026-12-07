//! Restrictive transaction mode only: no physical runtime or send capability.
//! Existing Store create/open remain Normal. Administrative selection requires
//! the separate actual held-source runtime; mode alone is never authority.
use lab_core::{admin_registry::{self, AdministrativeFamily}, execution, Envelope,
    LabError, StateReader};

pub(super) struct OperatingMode {
    mode: Mode,
}

enum Mode {
    Normal,
    AdministrativeRegistry { armed: bool, pause_intent_epoch: Option<u64> },
}

/// A private post-commit projection, never an admission or effect permit.
pub(super) enum ModeCommit {
    Unchanged,
    Pause { paused: bool },
}

impl OperatingMode {
    pub(super) fn normal() -> Self {
        Self { mode: Mode::Normal }
    }

    /// Only the fixed source issuer calls this with its opaque loaded runtime.
    pub(super) fn from_held_administrative_source(
        runtime: &crate::admin_registry_source::AdministrativeRuntime,
    ) -> Result<Self, LabError> {
        runtime.check_held()?;
        Ok(Self { mode: Mode::AdministrativeRegistry { armed: false, pause_intent_epoch: Some(0) } })
    }

    pub(super) fn is_administrative(&self) -> bool {
        matches!(&self.mode, Mode::AdministrativeRegistry { .. })
    }

    /// A process-local restrictive fence, not a canonical version or authority.
    /// Prepared resumes must retain and recheck the same Some epoch. Exhaustion
    /// is permanent for this session; it is never wrapped or reconstructed.
    pub(super) fn pause_intent_epoch(&self) -> Option<u64> {
        match &self.mode {
            Mode::Normal => None,
            Mode::AdministrativeRegistry { pause_intent_epoch, .. } => *pause_intent_epoch,
        }
    }

    /// Restrictive intent only, never a canonical pause receipt. A valid pause
    /// disarms even if its subsequent transaction/acknowledgement fails. No
    /// retained, failed or fresh resume is armed by this helper.
    pub(super) fn disarm_valid_pause_intent(&mut self, command: &Envelope) {
        if command.command_type == "lab.pause"
            && lab_core::validate_envelope(command).is_ok()
            && command.payload.as_object().is_some_and(|fields| fields.len() == 1
                && fields.get("paused").and_then(serde_json::Value::as_bool) == Some(true))
        {
            if let Mode::AdministrativeRegistry { armed, pause_intent_epoch } = &mut self.mode {
                *armed = false;
                *pause_intent_epoch = pause_intent_epoch.and_then(|epoch| epoch.checked_add(1));
            }
        }
    }

    #[cfg(test)]
    pub(super) fn administrative_fixture() -> Self {
        Self { mode: Mode::AdministrativeRegistry { armed: false, pause_intent_epoch: Some(0) } }
    }

    pub(super) fn check(
        &self,
        command: &Envelope,
        reader: &impl StateReader,
        evidence: Option<&execution::Evidence>,
        unrelated_evidence: bool,
    ) -> Result<ModeCommit, LabError> {
        let Mode::AdministrativeRegistry { armed, pause_intent_epoch } = &self.mode else {
            return Ok(ModeCommit::Unchanged);
        };
        if unrelated_evidence {
            return Err(LabError::Invalid(
                "administrative Store mode excludes unrelated verification".into(),
            ));
        }
        if command.command_type == "lab.pause" {
            if evidence.is_some() {
                return Err(LabError::Invalid(
                    "administrative pause requires only the owner control".into(),
                ));
            }
            let fields = command.payload.as_object().filter(|fields| fields.len() == 1);
            let paused = fields.and_then(|fields| fields.get("paused"))
                .and_then(serde_json::Value::as_bool).ok_or_else(|| LabError::Invalid(
                    "administrative pause requires exactly one boolean".into(),
                ))?;
            if !paused && pause_intent_epoch.is_none() {
                return Err(LabError::Conflict(
                    "administrative pause-intent epoch exhausted; resume is unavailable in this session".into(),
                ));
            }
            return Ok(ModeCommit::Pause { paused });
        }
        let family = admin_registry::classify(command, reader, evidence)?
            .ok_or_else(|| LabError::Invalid(
                "administrative Store mode excludes unrelated commands".into(),
            ))?;
        match family {
            AdministrativeFamily::ScopeAdmit | AdministrativeFamily::Submit
            | AdministrativeFamily::Claim | AdministrativeFamily::ConsumeStart
            | AdministrativeFamily::Enroll => {
                if !armed || pause_intent_epoch.is_none() {
                    return Err(LabError::Conflict(
                        "administrative Store requires a fresh explicit resume in this process".into(),
                    ));
                }
            }
            // Eligibility here removes no reducer/custody/read-debit checks.
            // These operations cannot construct a new publication start.
            AdministrativeFamily::Observe | AdministrativeFamily::RetirePartial | AdministrativeFamily::ReadAdmit
            | AdministrativeFamily::Revoke => {}
        }
        Ok(ModeCommit::Unchanged)
    }

    pub(super) fn committed(&mut self, change: ModeCommit) {
        if let (Mode::AdministrativeRegistry { armed, pause_intent_epoch }, ModeCommit::Pause { paused }) =
            (&mut self.mode, change)
        {
            *armed = !paused && pause_intent_epoch.is_some();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SqlReader, Store};
    use lab_core::{Entity, reserved_paid as paid};
    use serde_json::{json, Value};
    use std::{cell::RefCell, collections::BTreeMap};

    fn command(id: &str, kind: &str, payload: Value) -> Envelope {
        Envelope { schema_version: 2, command_id: id.into(), expected_head: None,
            preconditions: BTreeMap::new(), command_type: kind.into(), payload }
    }

    fn control(store: &Store, id: &str, paused: bool) -> Envelope {
        let mut command = command(id, "lab.pause", json!({"paused":paused}));
        command.preconditions.insert("lab:control".into(),
            store.entity("lab:control").unwrap().map_or(0, |entity| entity.version));
        command
    }

    fn armed(store: &Store) -> bool {
        matches!(&store.operating_mode.mode, Mode::AdministrativeRegistry { armed: true, .. })
    }

    #[test]
    fn fresh_owner_resume_arms_and_fresh_pause_disarms_the_actual_store() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&temp.path().join("lab.db"), "generation").unwrap();
        store.operating_mode = OperatingMode::administrative_fixture();
        assert!(!armed(&store));
        let pause = control(&store, "initial-pause", true);
        store.execute(&pause).unwrap();
        assert!(!armed(&store));
        let resume = control(&store, "explicit-resume", false);
        let receipt = store.execute(&resume).unwrap();
        assert!(armed(&store));
        assert_eq!(store.entity("lab:control").unwrap().unwrap().data, json!({"paused":false}));
        assert_eq!(store.receipt("explicit-resume").unwrap(), Some(receipt));
        let pause = control(&store, "explicit-pause", true);
        store.execute(&pause).unwrap();
        assert!(!armed(&store));
        assert_eq!(store.entity("lab:control").unwrap().unwrap().data, json!({"paused":true}));
        store.verify().unwrap();
    }

    #[test]
    fn reopen_starts_normal_and_admin_fixture_cannot_arm_from_a_retained_resume() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        let mut store = Store::create(&path, "generation").unwrap();
        assert!(matches!(&store.operating_mode.mode, Mode::Normal));
        store.operating_mode = OperatingMode::administrative_fixture();
        let resume = control(&store, "old-resume", false);
        let receipt = store.execute(&resume).unwrap();
        assert!(armed(&store));
        drop(store);
        let mut store = Store::open(&path, "generation").unwrap();
        assert!(matches!(&store.operating_mode.mode, Mode::Normal));
        assert_eq!(store.entity("lab:control").unwrap().unwrap().data, json!({"paused":false}));
        store.operating_mode = OperatingMode::administrative_fixture();
        let before = store.info().unwrap();
        assert_eq!(store.execute(&resume).unwrap(), receipt);
        assert_eq!(store.info().unwrap(), before);
        assert!(!armed(&store));
        let fresh = control(&store, "new-process-resume", false);
        store.execute(&fresh).unwrap();
        assert!(armed(&store));
    }

    #[test]
    fn denied_science_provider_modal_and_normal_mutations_leave_head_and_receipts_unchanged() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&temp.path().join("lab.db"), "generation").unwrap();
        store.operating_mode = OperatingMode::administrative_fixture();
        let resume = control(&store, "resume", false);
        store.execute(&resume).unwrap();
        let before = store.info().unwrap();
        for (id, kind, payload) in [
            ("normal", "session.create", json!({"session_id":"unrelated"})),
            ("science", "execution.scope_admit", json!({"scope_id":"scope",
                "investigation_id":"science","scope_sha256":"a".repeat(64)})),
            ("provider", "attempt.collect_provider", json!({"attempt_id":"attempt","collection_id":"collection"})),
            ("modal", "remote_sandbox.bootstrap_consume", json!({"attempt_id":"attempt",
                "prepared_sha256":"a".repeat(64),"payload_sha256":"b".repeat(64)})),
            ("funding", "authority.release", json!({"budget_id":"alpha","approval_sha256":"a".repeat(64)})),
        ] {
            let command = command(id, kind, payload);
            lab_core::validate_envelope(&command).unwrap();
            // Call the real transaction entry directly: the mode guard must
            // reject even when a prior public admission check is bypassed.
            assert!(matches!(store.execute_bound(&command, None, None, None),
                Err(LabError::Invalid(message)) if message.contains("administrative Store mode")));
            assert_eq!(store.info().unwrap(), before);
            assert!(store.receipt(id).unwrap().is_none());
        }
        assert!(store.entity("session:unrelated").unwrap().is_none());
        assert!(armed(&store));
        store.verify().unwrap();
    }

    #[test]
    fn failed_resume_after_reduction_and_writes_cannot_arm_or_commit_any_rows() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&temp.path().join("lab.db"), "generation").unwrap();
        store.operating_mode = OperatingMode::administrative_fixture();
        let before = store.info().unwrap();
        let resume = control(&store, "failed-resume", false);
        store.connection.execute_batch("CREATE TEMP TRIGGER generated_resume_receipt_fault BEFORE INSERT ON command_receipts BEGIN SELECT RAISE(ABORT,'generated receipt failure'); END;").unwrap();
        assert!(store.execute(&resume).is_err());
        assert!(!armed(&store));
        assert_eq!(store.info().unwrap(), before);
        assert!(store.entity("lab:control").unwrap().is_none());
        assert!(store.receipt("failed-resume").unwrap().is_none());
        store.connection.execute_batch("DROP TRIGGER generated_resume_receipt_fault;").unwrap();
        store.execute(&resume).unwrap();
        assert!(armed(&store));
        store.verify().unwrap();
    }

    #[test]
    fn stale_or_malformed_resume_never_arms() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&temp.path().join("lab.db"), "generation").unwrap();
        store.operating_mode = OperatingMode::administrative_fixture();
        let before = store.info().unwrap();
        let mut stale = control(&store, "stale-resume", false);
        stale.expected_head = Some("0".repeat(64));
        assert!(store.execute(&stale).is_err());
        for (index, payload) in [json!({"paused":false,"qualified":true}),
            json!({"paused":"false"}), json!({}), json!(false)].into_iter().enumerate()
        {
            let mut malformed = control(&store, &format!("malformed-{index}"), false);
            malformed.payload = payload;
            assert!(store.execute(&malformed).is_err());
        }
        assert!(!armed(&store));
        assert_eq!(store.info().unwrap(), before);
        assert!(store.entity("lab:control").unwrap().is_none());
    }

    #[test]
    fn normal_mode_and_retained_historical_receipts_keep_their_existing_behavior() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&temp.path().join("lab.db"), "generation").unwrap();
        let original = command("historical-session", "session.create", json!({"session_id":"original"}));
        let receipt = store.execute(&original).unwrap();
        store.operating_mode = OperatingMode::administrative_fixture();
        let before = store.info().unwrap();
        // The explicitly requested guard is after the retained-receipt check;
        // historical metadata remains readable and never changes the latch.
        assert_eq!(store.execute(&original).unwrap(), receipt);
        assert_eq!(store.info().unwrap(), before);
        assert!(!armed(&store));
    }

    #[derive(Default)]
    struct Reader {
        rows: BTreeMap<String, Entity>,
        reads: RefCell<Vec<String>>,
    }
    impl StateReader for Reader {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            self.reads.borrow_mut().push(key.into());
            Ok(self.rows.get(key).cloned())
        }
    }

    fn enrollment() -> paid::EnrollmentData {
        let hash = "a".repeat(64);
        let document = paid::EnrollmentDocument { schema_version: 1, profile: paid::PROFILE.into(),
            generation: "generation".into(), handoff_id: hash.clone(), activation_id: hash.clone(),
            activation_current_version: 1, budget_id: "alpha".into(),
            released_authority_nano_usd: lab_accounting::Money::new(100).unwrap(),
            retained_spent_floor_nano_usd: lab_accounting::Total::try_from("0".to_owned()).unwrap(),
            retained_hold_floor_nano_usd: lab_accounting::Total::try_from("0".to_owned()).unwrap(),
            exposure_mapping_sha256: hash.clone(), source_inventory_sha256: hash.clone(),
            account_reference: admin_registry::ACCOUNT.into(), workspace_id: None,
            sender_config_sha256: hash.clone(), cost_policy_sha256: hash.clone(),
            selection: paid::Selection::AdminRegistry { declaration_sha256: hash.clone() },
            maximum_reservation_nano_usd: lab_accounting::Money::new(10).unwrap(),
            aggregate_reservation_nano_usd: lab_accounting::Money::new(20).unwrap(),
            maximum_timeout_seconds: 30, maximum_request_bytes: 4096,
            maximum_response_bytes: Some(4096), fable_window:None, kimi_window: None,image_read_allowance: None,
            valid_from_unix_seconds: 1, valid_until_unix_seconds: 100 };
        paid::validate_document(&document).unwrap();
        paid::EnrollmentData { enrollment_id: paid::digest(&document).unwrap(), document,
            producer_profile: admin_registry::SOURCE.into(),
            origin: lab_core::remote::ObjectRef { sha256: hash, size_bytes: 128 },
            legacy_finality_established: false }
    }

    #[test]
    fn read_only_classifier_projection_gates_new_scope_and_enrollment_without_issuing_authority() {
        let mut mode = OperatingMode::administrative_fixture();
        let reader = Reader::default();
        let scope = command("scope", "admin_registry.scope_admit",
            json!({"scope_id":"selected-scope","scope_sha256":"a".repeat(64)}));
        assert!(matches!(mode.check(&scope, &reader, None, false), Err(LabError::Conflict(_))));
        let data = enrollment();
        let enroll = command("enroll", "reserved_paid.enroll", json!({"enrollment_sha256":data.enrollment_id}));
        let proof = execution::Evidence::ReservedPaid { evidence: paid::Evidence::Enroll { data } };
        assert!(matches!(mode.check(&enroll, &reader, Some(&proof), false), Err(LabError::Conflict(_))));
        assert!(matches!(mode.check(&enroll, &reader, None, false), Err(LabError::Invalid(_))));
        // Applying this private projection models only a committed owner
        // control in this read-only component case, not a source capability.
        mode.committed(ModeCommit::Pause { paused: false });
        assert!(mode.check(&scope, &reader, None, false).is_ok());
        assert!(mode.check(&enroll, &reader, Some(&proof), false).is_ok());
        assert!(mode.check(&scope, &reader, None, true).is_err());
        let mut modal = enrollment();
        modal.document.selection = paid::Selection::Provisioning {
            operation: paid::Operation::AppCreate, declaration_sha256: "a".repeat(64),
        };
        modal.document.account_reference = "modal-account".into();
        modal.document.workspace_id = Some("modal-workspace".into());
        modal.producer_profile = paid::SOURCE.into();
        paid::validate_document(&modal.document).unwrap();
        modal.enrollment_id = paid::digest(&modal.document).unwrap();
        let modal_command = command("modal-enroll", "reserved_paid.enroll",
            json!({"enrollment_sha256":modal.enrollment_id}));
        let modal_evidence = execution::Evidence::ReservedPaid {
            evidence: paid::Evidence::Enroll { data: modal },
        };
        assert!(matches!(mode.check(&modal_command, &reader, Some(&modal_evidence), false),
            Err(LabError::Invalid(_))));
        assert!(reader.reads.borrow().is_empty());
        // The actual Store still cannot commit a classified admin scope via
        // its generic reducer; no production typed positive path was added.
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&temp.path().join("lab.db"), "generation").unwrap();
        store.operating_mode = mode;
        let before = store.info().unwrap();
        assert!(store.execute_bound(&scope, None, None, Some(&execution::Evidence::StateOnly)).is_err());
        assert_eq!(store.info().unwrap(), before);
        assert!(store.receipt("scope").unwrap().is_none());
    }

    #[test]
    fn owned_collection_and_revoke_are_guard_eligible_disarmed_and_paused_with_point_reads_only() {
        let mode = OperatingMode::administrative_fixture();
        let mut reader = Reader::default();
        reader.rows.insert("lab:control".into(), Entity { key: "lab:control".into(),
            kind: "lab".into(), version: 1, data: json!({"paused":true}) });
        for (id, kind, payload) in [
            ("observe", "admin_registry.observe", json!({"attempt_id":"attempt","observation_id":"original"})),
            ("read", "admin_registry.read_admit", json!({"attempt_id":"attempt","read_id":"read","original_observation_id":"original"})),
        ] {
            assert!(mode.check(&command(id, kind, payload), &reader, None, false).is_ok());
        }
        let data = enrollment();
        let key = format!("reserved_paid_enrollment:{}", data.enrollment_id);
        reader.rows.insert(key.clone(), Entity { key: key.clone(), kind: "reserved_paid_enrollment".into(),
            version: 1, data: serde_json::to_value(&data).unwrap() });
        let revoke = command("revoke", "reserved_paid.revoke", json!({"enrollment_sha256":data.enrollment_id}));
        assert!(mode.check(&revoke, &reader, None, false).is_ok());
        assert_eq!(*reader.reads.borrow(), vec![key]);
        // The gate does not assert owned report/read-debit admission. Those
        // remain unimplemented typed Store obligations and core invariants.
    }

    #[test]
    fn submit_uses_actual_scope_point_read_and_payload_flags_cannot_select_admin() {
        let mode = OperatingMode::administrative_fixture();
        let reader = Reader::default();
        let submit = command("fake-submit", "execution.submit",
            json!({"scope_id":"missing","administrative":true,"qualified":true}));
        assert!(matches!(mode.check(&submit, &reader, None, false), Err(LabError::Invalid(_))));
        assert_eq!(*reader.reads.borrow(), vec!["admin_registry_scope:missing".to_owned()]);
        let temp = tempfile::tempdir().unwrap();
        let store = Store::create(&temp.path().join("lab.db"), "generation").unwrap();
        assert!(mode.check(&submit, &SqlReader(&store.connection), None, false).is_err());
        assert_eq!(store.info().unwrap().sequence, 0);
    }

    #[test]
    fn valid_pause_intent_disarms_before_failed_commit_without_reporting_canonical_success() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&temp.path().join("lab.db"), "generation").unwrap();
        store.operating_mode = OperatingMode::administrative_fixture();
        let resume = control(&store, "resume-before-failed-pause", false);
        store.execute(&resume).unwrap();
        assert!(armed(&store));
        let before = store.info().unwrap();
        let mut pause = control(&store, "stale-pause-intent", true);
        pause.expected_head = Some("0".repeat(64));
        store.operating_mode.disarm_valid_pause_intent(&pause);
        assert!(!armed(&store));
        assert!(store.execute(&pause).is_err());
        assert_eq!(store.info().unwrap(), before);
        assert!(store.receipt("stale-pause-intent").unwrap().is_none());
        assert_eq!(store.entity("lab:control").unwrap().unwrap().data, json!({"paused":false}));
        // The old resume is a retained receipt and cannot undo disarming.
        store.execute(&resume).unwrap();
        assert!(!armed(&store));
    }

    #[test]
    fn malformed_pause_and_every_resume_intent_cannot_change_mode_or_arm() {
        let mut mode = OperatingMode::administrative_fixture();
        for payload in [json!({"paused":false}), json!({"paused":true,"extra":true}),
            json!({"paused":"true"}), json!({})]
        {
            mode.disarm_valid_pause_intent(&command("intent", "lab.pause", payload));
            assert!(matches!(&mode.mode, Mode::AdministrativeRegistry { armed: false, .. }));
        }
        assert!(mode.is_administrative());
        let mut normal = OperatingMode::normal();
        normal.disarm_valid_pause_intent(&command("pause", "lab.pause", json!({"paused":true})));
        assert!(!normal.is_administrative());
    }

    #[test]
    fn later_failed_pause_invalidates_an_older_resume_capture_even_when_canonical_version_is_unchanged() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&temp.path().join("lab.db"), "generation").unwrap();
        store.operating_mode = OperatingMode::administrative_fixture();
        let original_resume = control(&store, "initial-resume", false);
        store.execute(&original_resume).unwrap();
        let before = store.info().unwrap();
        let canonical_version = store.entity("lab:control").unwrap().unwrap().version;
        let captured_epoch = store.operating_mode.pause_intent_epoch();
        assert_eq!(captured_epoch, Some(0));
        let mut pause = control(&store, "later-pause-intent", true);
        pause.expected_head = Some("0".repeat(64));
        store.operating_mode.disarm_valid_pause_intent(&pause);
        assert_eq!(store.operating_mode.pause_intent_epoch(), Some(1));
        assert!(!armed(&store));
        assert!(store.execute(&pause).is_err());
        assert_eq!(store.info().unwrap(), before);
        assert_eq!(store.entity("lab:control").unwrap().unwrap().version, canonical_version);
        // This is the comparison root's typed Snapshot/VerifiedControl must
        // enforce before committing its prepared resume. A canonical version
        // comparison alone would miss the later failed pause intent.
        assert_ne!(captured_epoch, store.operating_mode.pause_intent_epoch());
        assert!(store.operating_mode.pause_intent_epoch().is_some());
        store.execute(&original_resume).unwrap();
        assert!(!armed(&store));
        assert_ne!(captured_epoch, store.operating_mode.pause_intent_epoch());
        if let Mode::AdministrativeRegistry { pause_intent_epoch, .. } = &mut store.operating_mode.mode {
            *pause_intent_epoch = Some(u64::MAX);
        }
        store.operating_mode.disarm_valid_pause_intent(&pause);
        assert_eq!(store.operating_mode.pause_intent_epoch(), None);
        store.execute(&original_resume).unwrap();
        assert!(!armed(&store));
        assert_eq!(store.operating_mode.pause_intent_epoch(), None);
        let fresh_resume = control(&store, "resume-after-overflow", false);
        assert!(store.execute(&fresh_resume).is_err());
        assert_eq!(store.info().unwrap(), before);
    }

    #[test]
    fn duplicate_pause_intents_advance_epoch_and_overflow_permanently_refuses_resume_or_new_work() {
        let mut mode = OperatingMode::administrative_fixture();
        let pause = command("same-pause", "lab.pause", json!({"paused":true}));
        mode.disarm_valid_pause_intent(&pause);
        assert_eq!(mode.pause_intent_epoch(), Some(1));
        mode.disarm_valid_pause_intent(&pause);
        assert_eq!(mode.pause_intent_epoch(), Some(2));
        if let Mode::AdministrativeRegistry { armed, pause_intent_epoch } = &mut mode.mode {
            *armed = true;
            *pause_intent_epoch = Some(u64::MAX);
        }
        mode.disarm_valid_pause_intent(&pause);
        assert_eq!(mode.pause_intent_epoch(), None);
        assert!(matches!(&mode.mode, Mode::AdministrativeRegistry { armed: false, .. }));
        let reader = Reader::default();
        let resume = command("new-resume", "lab.pause", json!({"paused":false}));
        assert!(matches!(mode.check(&resume, &reader, None, false), Err(LabError::Conflict(_))));
        // Even an internal stale post-commit projection cannot renew a session
        // whose restrictive fence has exhausted its finite counter.
        mode.committed(ModeCommit::Pause { paused: false });
        assert!(matches!(&mode.mode, Mode::AdministrativeRegistry { armed: false, .. }));
        let scope = command("scope", "admin_registry.scope_admit",
            json!({"scope_id":"scope","scope_sha256":"a".repeat(64)}));
        assert!(matches!(mode.check(&scope, &reader, None, false), Err(LabError::Conflict(_))));
        assert!(mode.check(&pause, &reader, None, false).is_ok());
        mode.committed(ModeCommit::Pause { paused: true });
        mode.disarm_valid_pause_intent(&pause);
        assert_eq!(mode.pause_intent_epoch(), None);
        let observe = command("observe", "admin_registry.observe",
            json!({"attempt_id":"attempt","observation_id":"original"}));
        assert!(mode.check(&observe, &reader, None, false).is_ok());
        assert_eq!(OperatingMode::normal().pause_intent_epoch(), None);
    }
}
