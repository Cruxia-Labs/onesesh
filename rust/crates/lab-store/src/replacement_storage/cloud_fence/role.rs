use super::*;
use crate::sandbox::native_socket::OlmoProbeSocket;
use crate::{activation, olmo_role_source as source, replacement_fence_wire::wire, SqlReader};
use lab_core::olmo::{Role, RoleSourceUse};

/// Capable only of observations for starts on the separately opened campaign Store.
pub struct RoleFenceBroker(Broker);
/// Created only after an original claim and live root-managed witness have been verified together.
pub struct RoleStartWitness {
    pub(crate) observation: Verified,
    pub(crate) selected_sender: String,
    pub(crate) data: RoleSourceUse,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replacement_storage::gpu_activation::tests::{fixture, generated_handoff};
    use lab_core::activation::{ActivationData, AdmittedEffect};
    use serde_json::json;
    #[test]
    fn gpu_role_source_matches_all_five_original_roles_and_rejects_a_different_source_or_sender() {
        check_role_sources(false);
    }
    #[test]
    fn gpu_role_stdin_reopen_checks_three_numerical_roles_exact_head_packet_and_original_start() {
        check_role_sources(true);
    }
    fn check_role_sources(stdin: bool) {
        let g: Value =
            serde_json::from_slice(include_bytes!("../cloud_fence_generated.json")).unwrap();
        let mut prior: Window = serde_json::from_value(g["window"].clone()).unwrap();
        let enrollment = fixture(generated_handoff(), &prior.generation);
        let active:ActivationData=serde_json::from_value(json!({
            "activation_id":enrollment.policy_document["activation_sha256"],
            "document":enrollment.activation_document,"fence":prior.original_fence,"origin_sha256":"b".repeat(64)
        })).unwrap();
        prior.activation_sha256 = active.activation_id.clone();
        prior.retirement_receipt_sha256 = active.document.retirement_receipt_sha256.clone();
        let mut w = prior.clone();
        w.schema = ROLE_WINDOW.into();
        let pin = "1".repeat(64);
        for role in lab_core::olmo::ROLES {
            let b:AdmittedEffect=serde_json::from_value(json!({"effect":{
                "specification_sha256":pin,"instrument_sha256":pin,"request_sha256":pin,"resource_class":"gpu",
                "reservation_nano_usd":1,"effect":{"kind":"olmo","role":role,"request_bytes":10}},
                "activation":{"handoff_id":pin,"activation_id":active.activation_id,"current_version":1,
                "capability_id":"olmo-three-updates","target_enrollment_sha256":pin,"source_fence_fingerprint_sha256":pin}
            })).unwrap();
            source::select(&w, &prior, &active, &b, role, &pin).unwrap();
            let head = "3".repeat(64);
            let attempt = format!("attempt-{}", role.label());
            let label = if role == Role::Inspector {
                "probe"
            } else {
                role.label()
            };
            let claim = Envelope {
                schema_version: 2,
                command_id: format!("{attempt}-claim"),
                command_type: "attempt.claim".into(),
                expected_head: Some("9".repeat(64)),
                preconditions: [(format!("attempt:{attempt}"), 1)].into(),
                payload: json!({"attempt_id":attempt,"worker_id":"test-worker"}),
            };
            let cmd = Envelope {
                command_id: format!("olmo-{label}-start-{attempt}"),
                command_type: "attempt.consume_start".into(),
                expected_head: Some(head.clone()),
                ..claim.clone()
            };
            let receipt = crate::Receipt {
                command_id: claim.command_id.clone(),
                request_hash: request_hash(&claim).unwrap(),
                sequence: 5,
                head: head.clone(),
                outcome: json!({"status":"dispatching","dispatch_authorized":false,
                "attempt_id":attempt,"worker_id":"test-worker","external_outcome":"unresolved"}),
            };
            let mut challenge = g["challenge"].clone();
            challenge["action_sha256"] = json!(request_hash(&cmd).unwrap());
            challenge["activation_sha256"] = json!(w.activation_sha256);
            challenge["head"] = json!(head);
            challenge["window_sha256"] = json!(sagrada_lab::sha256(&wire(&w).unwrap()));
            let mut observation = g["observation"].clone();
            observation["challenge_sha256"] =
                json!(sagrada_lab::sha256(&wire(&challenge).unwrap()));
            let original = source::Original {
                schema: "olmo-replacement-role-source/1".into(),
                role,
                sender_release_sha256: pin.clone(),
                claim: claim.clone(),
                claim_receipt: receipt,
                window: serde_json::to_value(&w).unwrap(),
                challenge,
                observation,
            };
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("private-source");
            let a = lab_artifacts::ArchiveStore::create(&path).unwrap();
            let blob = a.put(&wire(&original).unwrap()).unwrap();
            drop(a);
            let a = lab_artifacts::ArchiveStore::open(&path).unwrap();
            let mut data = RoleSourceUse {
                role,
                activation_sha256: active.activation_id.clone(),
                sender_release_sha256: pin.clone(),
                claim_request_sha256: request_hash(&claim).unwrap(),
                original: lab_core::handoff::PrivateArchiveIdentity {
                    sha256: blob.sha256,
                    bytes: blob.bytes,
                },
            };
            if stdin {
                let command = Envelope {
                    schema_version: 2,
                    command_id: format!("olmo-stdin-{attempt}"),
                    command_type: "remote_sandbox.bootstrap_consume".into(),
                    expected_head: Some(head.clone()),
                    preconditions: [(format!("sandbox_bootstrap_intent:{attempt}"), 0)].into(),
                    payload: json!({"attempt_id":attempt,"payload_sha256":"3".repeat(64),"prepared_sha256":"9".repeat(64)}),
                };
                let mut challenge = original.challenge.clone();
                challenge["action_sha256"] = json!(request_hash(&command).unwrap());
                let mut observation = original.observation.clone();
                observation["challenge_sha256"] =
                    json!(sagrada_lab::sha256(&wire(&challenge).unwrap()));
                let bundle = source::BootstrapOriginal {
                    schema: "olmo-replacement-stdin-source/1".into(),
                    start_original: data.original.clone(),
                    window: original.window.clone(),
                    challenge,
                    observation,
                };
                let blob = a.put(&wire(&bundle).unwrap()).unwrap();
                let summary = RoleSourceUse {
                    original: lab_core::handoff::PrivateArchiveIdentity {
                        sha256: blob.sha256,
                        bytes: blob.bytes,
                    },
                    ..data.clone()
                };
                drop(a);
                let a = lab_artifacts::ArchiveStore::open(&path).unwrap();
                let verify = |c: &Envelope, start: &RoleSourceUse| {
                    source::verify_bootstrap(c, &a, start, &summary, &prior, &active, &b, role)
                };
                assert_eq!(verify(&command, &data).is_ok(), role.numerical());
                let mut changed = command.clone();
                changed.expected_head = Some("2".repeat(64));
                assert!(verify(&changed, &data).is_err());
                let mut changed = command.clone();
                changed.payload["prepared_sha256"] = json!("8".repeat(64));
                assert!(verify(&changed, &data).is_err());
                assert!(verify(&command, &summary).is_err());
                continue;
            }
            source::verify_original(&cmd, &a, &w.generation, &data, &prior, &active, &b, role)
                .unwrap();
            data.claim_request_sha256 = "a".repeat(64);
            assert!(source::verify_original(
                &cmd,
                &a,
                &w.generation,
                &data,
                &prior,
                &active,
                &b,
                role
            )
            .is_err());
            assert!(source::select(&prior, &prior, &active, &b, role, &pin).is_err());
            assert!(source::select(&w, &prior, &active, &b, role, &"7".repeat(64)).is_err());
            let other = if role == Role::Parent {
                Role::Writer
            } else {
                Role::Parent
            };
            assert!(source::select(&w, &prior, &active, &b, other, &pin).is_err());
            let mut moved = w.clone();
            moved.setup_snapshot_sha256 = "a".repeat(64);
            assert!(source::select(&moved, &prior, &active, &b, role, &pin).is_err());
        }
    }
}
impl RoleFenceBroker {
    pub fn open(pin: FilePin) -> Result<Self, LabError> {
        Ok(Self(Broker::open_for(pin, ROLE_WINDOW)?))
    }
    fn selection(
        s: &Store,
        c: &Envelope,
        claim: &Envelope,
        role: Role,
    ) -> Result<crate::Receipt, LabError> {
        let gate = s
            .gpu_campaign_gate
            .as_ref()
            .ok_or_else(|| storage("replacement campaign Store required"))?;
        gate.validate_command(c)?;
        gate.validate_command(claim)?;
        let receipt = s
            .receipt(&claim.command_id)?
            .ok_or_else(|| storage("original role claim receipt missing"))?;
        source::pair(c, claim, &receipt, role)?;
        Ok(receipt)
    }
    fn check(
        s: &Store,
        c: &Envelope,
        role: Role,
        sender: &str,
        w: &Window,
    ) -> Result<String, LabError> {
        let r = SqlReader(&s.connection);
        let tip = s.info()?;
        require(
            c.expected_head.as_deref() == Some(&tip.head) && tip.generation == w.generation,
            "replacement start head or generation changed",
        )?;
        s.gpu_campaign_gate
            .as_ref()
            .ok_or_else(|| storage("campaign Store missing"))?
            .check_next(c, &s.connection, &tip)?;
        let (bound, active) = crate::execution::capture_operational_start(c, &r)?
            .ok_or_else(|| storage("original admitted OLMo effect required"))?;
        let prior = activation::prior_role_source_window(
            &s.private_artifacts,
            &s.private_archives,
            &active,
        )?
        .ok_or_else(|| storage("replacement activation source history required"))?;
        let campaign=source::campaign_for_command(&r,c,&active,role)?;
        source::select_selected(w, &prior, &active, &bound, role, sender,Some(campaign.as_ref()))?;
        w.check_physical(s)?;
        Ok(campaign.stages[&role].sender_release_sha256.clone())
    }
    pub fn request(
        &self,
        s: &Store,
        c: &Envelope,
        claim: &Envelope,
        receiver: &OlmoProbeSocket,
    ) -> Result<Value, LabError> {
        let role = receiver.role();
        Self::selection(s, c, claim, role)?;
        if let Some(r) = s.receipt(&c.command_id)? {
            require(
                r.request_hash == request_hash(c)?,
                "different start already owns this identity",
            )?;
            return serde_json::to_value(r).map_err(storage);
        }
        receiver.check_current()?;
        // Check the original state and preconditions before using an observer slot.
        s.execution_admission(c)?;
        self.0.issue(s, c, |w| {
            Self::check(s, c, role, receiver.config_sha256(), w).map(|_| ())
        })
    }
    pub fn take(
        &self,
        s: &Store,
        c: &Envelope,
        claim: &Envelope,
        receiver: &OlmoProbeSocket,
    ) -> Result<RoleStartWitness, LabError> {
        receiver.check_current()?;
        let role = receiver.role();
        let sender = receiver.config_sha256();
        let receipt = Self::selection(s, c, claim, role)?;
        let mut enrolled=None;
        let observation = self.0.finish(c, |w| {
            enrolled=Some(Self::check(s,c,role,sender,w)?);
            Ok(())
        })?;
        let selected_sender=enrolled.ok_or_else(||storage("Missing enrolled sender observation"))?;
        let (w, h, r) = observation.originals();
        let package = source::Original {
            schema: "olmo-replacement-role-source/1".into(),
            role,
            sender_release_sha256: sender.to_owned(),
            claim: claim.clone(),
            claim_receipt: receipt,
            window: lab_core::decode_record_json(w)?,
            challenge: lab_core::decode_record_json(h)?,
            observation: lab_core::decode_record_json(r)?,
        };
        let raw = wire(&package)?;
        require(
            raw.len() <= 64 * 1024,
            "replacement role source original exceeds the replay bound",
        )?;
        let a = s.private_archives.put(&raw).map_err(storage)?;
        let data = RoleSourceUse {
            role,
            activation_sha256: observation.selected_window()?.activation_sha256,
            sender_release_sha256: sender.to_owned(),
            claim_request_sha256: request_hash(claim)?,
            original: lab_core::handoff::PrivateArchiveIdentity {
                sha256: a.sha256,
                bytes: a.bytes,
            },
        };
        Ok(RoleStartWitness { observation, data, selected_sender })
    }

    fn check_stdin(
        s: &Store,
        c: &Envelope,
        receiver: &OlmoProbeSocket,
        w: &Window,
    ) -> Result<(RoleSourceUse,String), LabError> {
        let campaign = s
            .gpu_campaign_gate
            .as_ref()
            .ok_or_else(|| storage("replacement campaign Store required"))?;
        let tip = s.info()?;
        let attempt = c.payload["attempt_id"]
            .as_str()
            .ok_or_else(|| storage("missing numerical attempt"))?;
        let (task, bound, active, start) =
            source::bootstrap_context(&SqlReader(&s.connection), attempt)?;
        let start = start.ok_or_else(|| storage("original replacement role proof missing"))?;
        require(
            c.command_type == "remote_sandbox.bootstrap_consume"
                && c.expected_head.as_deref() == Some(&tip.head)
                && tip.generation == w.generation
                && task.stage.role == receiver.role()
                && receiver.role() == start.role
                && start.activation_sha256 == active.activation_id
                && start.sender_release_sha256 == receiver.config_sha256(),
            "replacement stdin differs from the pending role or head",
        )?;
        campaign.validate_command(c)?;
        campaign.check_next(c, &s.connection, &tip)?;
        let prior = activation::prior_role_source_window(
            &s.private_artifacts,
            &s.private_archives,
            &active,
        )?
        .ok_or_else(|| storage("replacement activation source missing"))?;
        let campaign=source::campaign_for_command(&SqlReader(&s.connection),c,&active,start.role)?;
        source::select_selected(
            w,
            &prior,
            &active,
            &bound,
            start.role,
            receiver.config_sha256(),Some(campaign.as_ref()),
        )?;
        receiver.check_current()?;
        w.check_physical(s)?;
        let selected_sender=campaign.stages[&start.role].sender_release_sha256.clone();
        Ok((start,selected_sender))
    }
    pub(crate) fn request_stdin(
        &self,
        s: &Store,
        c: &Envelope,
        receiver: &OlmoProbeSocket,
    ) -> Result<Value, LabError> {
        self.0
            .issue(s, c, |w| Self::check_stdin(s, c, receiver, w).map(|_| ()))
    }
    pub(crate) fn take_stdin(
        &self,
        s: &Store,
        c: &Envelope,
        receiver: &OlmoProbeSocket,
    ) -> Result<RoleStartWitness, LabError> {
        let mut selected = None;
        let observation = self.0.finish(c, |w| {
            selected = Some(Self::check_stdin(s, c, receiver, w)?);
            Ok(())
        })?;
        let (mut data, selected_sender) =
            selected.ok_or_else(|| storage("original replacement role proof missing"))?;
        let (w, h, r) = observation.originals();
        let original = source::BootstrapOriginal {
            schema: "olmo-replacement-stdin-source/1".into(),
            start_original: data.original,
            window: lab_core::decode_record_json(w)?,
            challenge: lab_core::decode_record_json(h)?,
            observation: lab_core::decode_record_json(r)?,
        };
        let raw = wire(&original)?;
        require(
            raw.len() <= 64 * 1024,
            "replacement bootstrap original exceeds the replay bound",
        )?;
        let a = s.private_archives.put(&raw).map_err(storage)?;
        data.original = lab_core::handoff::PrivateArchiveIdentity {
            sha256: a.sha256,
            bytes: a.bytes,
        };
        Ok(RoleStartWitness { observation, data, selected_sender })
    }
}
