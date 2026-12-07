//! The coordinator retains the destination and exact intent before making a
//! single socket call. Collection reconstructs that intent without taking a permit.
use super::*;
use crate::fixed_tiny_host::Endpoint;
use lab_store::tiny_release::{
    FixedSenderConfig, MixedSenderConfig, MIXED_IMAGE, MIXED_SENDER_PATH,
    POLICY_IMAGE, POLICY_SENDER_PATH, POLICY_SENDER_PROFILE,
};

#[derive(Clone)]
pub(super) enum Host {
    Original,
    Mixed { draw_release: Arc<Release>, endpoint: Endpoint },
}

impl Host {
    fn endpoint(&self) -> Endpoint {
        match self {
            Self::Original => Endpoint::Original,
            Self::Mixed { endpoint, .. } => *endpoint,
        }
    }
}

fn require_resource_guard(endpoint:Endpoint,start:Option<Instant>,guard:Option<&lab_store::existing_host::ResourceSendGuard>)->Result<(),LabError>{
 if start.is_some() && matches!(endpoint, Endpoint::Mixed | Endpoint::Policy) {
  guard.ok_or_else(||invalid("mixed first send requires owned staged resource guard"))?.check_current()?;
 }
 Ok(())
}

impl TinyAdapter {
    pub fn load_fixed_host(path: &Path) -> Result<Self, LabError> {
        if path.as_os_str() == MIXED_SENDER_PATH || path.as_os_str() == POLICY_SENDER_PATH {
            let (bytes, config) = MixedSenderConfig::load(path)?;
            return Ok(Self::from_mixed_config(&bytes, config));
        }
        let (bytes, config) = FixedSenderConfig::load(path)?;
        Ok(Self {
            config_sha256: sha(&bytes),
            release: config.release,
            work_root: config.work_root,
            target: TinyTarget::FixedHost {
                supervisor_sha256: config.supervisor_sha256,
                host: Host::Original,
            },
        })
    }

    fn from_mixed_config(bytes: &[u8], config: MixedSenderConfig) -> Self {
        Self {
            config_sha256: sha(bytes),
            release: config.training_release,
            work_root: config.work_root,
            target: TinyTarget::FixedHost {
                supervisor_sha256: config.supervisor_sha256,
                host: Host::Mixed {
                    draw_release: Arc::new(config.draw_release),
                    endpoint: if config.profile == POLICY_SENDER_PROFILE {
                        Endpoint::Policy
                    } else {
                        Endpoint::Mixed
                    },
                },
            },
        }
    }

    pub(super) fn fixed_exchange(
        &self,
        invocation: &TinyInvocation,
        binding: &ExecutionBinding,
        supervisor_sha256: &str,
        host: &Host,
        start: Option<Instant>,
    ) -> Result<LocalReport, LabError> {
        // Refuse before packet construction, private-directory creation or intent publication.
        require_resource_guard(host.endpoint(),start,invocation.resource_guard.as_deref())?;
        let release = self.release_for(&invocation.instrument.adapter_release_sha256)?;
        let endpoint = host.endpoint();
        if endpoint == Endpoint::Policy && binding.operating_policy_sha256.is_none() {
            return Err(invalid("policy worker requires a retained policy consumption binding"));
        }
        let packet = input_packet(invocation, release, binding)?;
        let intent = intent_bytes(
            endpoint,
            &self.config_sha256,
            supervisor_sha256,
            &sha(&launch_journal(invocation, binding, &packet)?),
            &release.release_sha256,
        )?;
        let root = self.work_root.join(attempt_name(
            &binding.authority_generation,
            &binding.consumption_command_id,
        )?);
        private_dir(&self.work_root)?;
        fixed_intent(&root, &intent, start)?;
        // A crash before the first send followed by grant revocation must not
        // turn recovery into the first disclosure of model or training bytes.
        let wire_body = match start {
            Some(_) => packet,
            None => collection_locator(binding, &packet)?,
        };
        let timeout = u64::from(invocation.instrument.timeout_seconds);
        let raw = crate::fixed_tiny_host::exchange_at_guarded(
            endpoint, supervisor_sha256, &wire_body, start, timeout,
            invocation.resource_guard.as_deref(),
        )
        .map_err(|_| uncertain("fixed worker returned no verified result; retain obligation"))?;
        result_report(
            &raw,
            binding,
            &sha(&invocation.request_bytes),
            &release.release_sha256,
            &invocation.instrument,
        )
    }
}

fn intent_bytes(
    endpoint: Endpoint,
    sender: &str,
    supervisor: &str,
    launch: &str,
    release: &str,
) -> Result<Vec<u8>, LabError> {
    let mut intent = json!({"schema_version":1, "kind":"fixed_host_tiny_intent_v1",
        "sender_config_sha256":sender, "supervisor_sha256":supervisor, "launch_journal_sha256":launch});
    if matches!(endpoint, Endpoint::Mixed | Endpoint::Policy) {
        intent["schema_version"] = json!(2);
        intent["kind"] = json!("fixed_mixed_tiny_intent_v2");
        intent["socket"] = json!(endpoint.path());
        intent["image_id"] = json!(if endpoint == Endpoint::Policy { POLICY_IMAGE } else { MIXED_IMAGE });
        intent["release_sha256"] = json!(release);
    }
    lab_core::canonical_record_bytes(&intent)
}

fn collection_locator(
    binding: &ExecutionBinding,
    original_packet: &[u8],
) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&json!({
        "schema_version": 1,
        "execution_binding": binding,
        "input_packet_sha256": sha(original_packet),
    }))
}

fn fixed_intent(root: &Path, intent: &[u8], start: Option<Instant>) -> Result<(), LabError> {
    let path = root.join("fixed-host-intent.json");
    if let Some(deadline) = start {
        require_fresh_start(deadline, Instant::now())?;
        new_dir(root)?;
        sync_dir(
            root.parent()
                .ok_or_else(|| invalid("fixed sender journal parent missing"))?,
        )?;
        drop(write_new(&path, intent)?);
        sync_dir(root)?;
        require_fresh_start(deadline, Instant::now())
    } else {
        private_dir(root)?;
        if regular(&path, MAX_CONFIG, true)? != intent {
            return Err(uncertain(
                "fixed sender collection differs from retained destination or inputs",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collection_sends_only_original_attribution_and_packet_digest() {
        let binding = super::super::tests::binding();
        let packet = b"private model bytes that did not reach the worker";
        let bytes = collection_locator(&binding, packet).unwrap();
        let expected = json!({"schema_version":1,"execution_binding":binding,"input_packet_sha256":sha(packet)});
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            expected
        );
        assert_ne!(collection_locator(&binding, b"changed").unwrap(), bytes);
    }

    #[test]
    fn uncertain_start_can_only_collect_the_original_intent() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap().join("attempt");
        let deadline = Some(Instant::now() + Duration::from_secs(30));
        assert!(fixed_intent(&root, b"original", None).is_err());
        assert!(!root.exists());
        fixed_intent(&root, b"original", deadline).unwrap();
        assert!(fixed_intent(&root, b"original", deadline).is_err());
        assert!(fixed_intent(&root, b"different", None).is_err());
        fixed_intent(&root, b"original", None).unwrap();
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    }

    #[test]
    fn expiry_or_incomplete_intent_cannot_be_repaired_by_start_or_collect() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap().join("attempt");
        assert!(fixed_intent(&root, b"original", Some(Instant::now())).is_err());
        assert!(!root.exists());
        new_dir(&root).unwrap();
        assert!(fixed_intent(&root, b"original", None).is_err());
        assert!(fixed_intent(
            &root,
            b"original",
            Some(Instant::now() + Duration::from_secs(30))
        )
        .is_err());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    }

    fn mixed_document() -> serde_json::Value {
        use lab_store::tiny_release::{MIXED_DRAW, MIXED_SENDER_PROFILE, MIXED_TRAIN};
        let mut draw: serde_json::Value =
            serde_json::from_slice(include_bytes!("mixed_release_fixture.json")).unwrap();
        draw["release_sha256"] = json!(MIXED_DRAW);
        let mut training = draw.clone();
        training["schema_version"] = json!(1);
        training["adapter"] = json!("rust_tiny_local_v1");
        training["source_sha256"]
            .as_object_mut()
            .unwrap()
            .retain(|name, _| SOURCE_FILES.contains(&name.as_str()));
        training["release_sha256"] = json!(MIXED_TRAIN);
        json!({"schema_version":3, "profile":MIXED_SENDER_PROFILE, "supervisor_sha256":"1".repeat(64),
            "target_evidence_sha256":"2".repeat(64), "image_id":MIXED_IMAGE, "work_root":"/var/lib/generated",
            "training_release":training,"draw_release":draw})
    }

    fn bytes(doc: &serde_json::Value) -> Vec<u8> {
        lab_core::canonical_record_bytes(doc).unwrap()
    }

    #[test]
    fn policy_sender_selects_the_successor_socket_and_rejects_a_legacy_release() {
        use lab_store::tiny_release::{POLICY_DRAW, POLICY_TRAIN};
        let mut doc = mixed_document();
        doc["schema_version"] = json!(4);
        doc["profile"] = json!(POLICY_SENDER_PROFILE);
        doc["image_id"] = json!(POLICY_IMAGE);
        for (field, digest) in [("training_release", POLICY_TRAIN), ("draw_release", POLICY_DRAW)] {
            doc[field]["source_sha256"]["rust_tiny_bridge_v1.py"] =
                json!("657824bae75e124291cebdc70cc798dc62b2e75ea181c8b23ae0f9f0cdaa9376");
            doc[field]["release_sha256"] = json!(digest);
        }
        let raw = bytes(&doc);
        let sender = TinyAdapter::from_mixed_config(&raw, MixedSenderConfig::parse(&raw).unwrap());
        let TinyTarget::FixedHost { host, .. } = sender.target else {
            panic!("fixed host expected");
        };
        assert_eq!(host.endpoint().path(), "/run/onesesh-tiny-host-policy-v1.sock");
        assert!(require_resource_guard(host.endpoint(), Some(Instant::now()), None).is_err());
        doc["draw_release"] = mixed_document()["draw_release"].clone();
        assert!(MixedSenderConfig::parse(&bytes(&doc)).is_err());
    }

    #[test]
    fn mixed_config_pins_complete_measured_documents_and_never_selects_v1_parser() {
        let doc = mixed_document();
        let raw = bytes(&doc);
        MixedSenderConfig::parse(&raw).unwrap();
        assert!(FixedSenderConfig::parse(&raw).is_err());
        for key in ["training_release", "draw_release"] {
            for change in ["release_sha256", "interpreter_sha256", "python"] {
                let mut bad = doc.clone();
                bad[key][change] = json!("8".repeat(64));
                assert!(MixedSenderConfig::parse(&bytes(&bad)).is_err());
            }
            let mut bad = doc.clone();
            bad[key]["source_sha256"]["contracts.py"] = json!("8".repeat(64));
            assert!(MixedSenderConfig::parse(&bytes(&bad)).is_err());
        }
        for (key, value) in [
            ("schema_version", json!(2)),
            ("profile", json!(lab_store::tiny_release::FIXED_V2)),
            ("socket", json!(Endpoint::Original.path())),
            ("release", doc["training_release"].clone()),
            ("draw_release", doc["training_release"].clone()),
            ("image_id", json!("sha256:wrong")),
            ("target_evidence_sha256", json!(null)),
            ("supervisor_sha256", json!("x")),
        ] {
            let mut bad = doc.clone();
            bad[key] = value;
            assert!(MixedSenderConfig::parse(&bytes(&bad)).is_err());
        }
    }

    #[test]
    fn mixed_sender_uses_authoritative_release_and_bounds_training_and_episode_draws() {
        use lab_store::tiny_release::{MIXED_DRAW, MIXED_TRAIN};
        let raw = bytes(&mixed_document());
        let sender = TinyAdapter::from_mixed_config(&raw, MixedSenderConfig::parse(&raw).unwrap());
        assert_eq!(sender.release_sha256(), MIXED_TRAIN);
        assert_eq!(sender.evaluation_release_sha256(), MIXED_DRAW);
        assert!(sender.release_for(&"7".repeat(64)).is_err());
        let mut training =
            super::super::tests::invocation(sender.release_for(MIXED_TRAIN).unwrap());
        training.instrument.timeout_seconds = 180;
        sender.validate_invocation(&training).unwrap();
        training.instrument.timeout_seconds = 181;
        assert!(sender.validate_invocation(&training).is_err());
        training.instrument.timeout_seconds = 1;
        training.instrument.adapter_release_sha256 = MIXED_DRAW.into();
        assert!(sender.validate_invocation(&training).is_err());

        let fixture: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../lab-core/src/evaluation/python_fixture.json"
        ))
        .unwrap();
        let mut request = fixture["request"].clone();
        let mut instrument = training.instrument;
        instrument.inputs = request["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| {
                let role = file["name"].as_str().unwrap();
                tiny::TinyInput {
                    role: role.into(),
                    artifact_sha256: file["sha"].as_str().unwrap().into(),
                    size_bytes: 1,
                    grant_id: role.into(),
                }
            })
            .collect();
        assert!(sender
            .check_selection(&instrument, &bytes(&request))
            .is_err()); // fixture purpose
        request["parameters"]["draw_descriptor"]["purpose"] = json!("episode");
        request["parameters"]["draw_descriptor"]["seed"] = json!(35001234);
        request["parameters"]["draw_descriptor_sha256"] =
            json!(sha(&bytes(&request["parameters"]["draw_descriptor"])));
        instrument.timeout_seconds = 60;
        sender
            .check_selection(&instrument, &bytes(&request))
            .unwrap();
        instrument.timeout_seconds = 61;
        assert!(sender
            .check_selection(&instrument, &bytes(&request))
            .is_err());
        instrument.timeout_seconds = 1;
        request["parameters"] =
            json!({"evaluation_name":"dev","evaluation_identity":"9".repeat(64)});
        assert!(sender
            .check_selection(&instrument, &bytes(&request))
            .is_err()); // stripped schema 2
        instrument.adapter_release_sha256 = MIXED_TRAIN.into();
        assert!(sender
            .check_selection(&instrument, &bytes(&request))
            .is_err()); // V1 eval on mixed host
    }

    #[test]
    fn mixed_recovery_cannot_rebind_unresolved_original_intent_or_selected_release() {
        use lab_store::tiny_release::{MIXED_DRAW, MIXED_TRAIN};
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let old = intent_bytes(Endpoint::Original, "s", "h", "j", MIXED_TRAIN).unwrap();
        assert_eq!(old, br#"{"kind":"fixed_host_tiny_intent_v1","launch_journal_sha256":"j","schema_version":1,"sender_config_sha256":"s","supervisor_sha256":"h"}"#);
        let intent = |s, h, j, r| intent_bytes(Endpoint::Mixed, s, h, j, r).unwrap();
        let mixed = intent("s", "h", "j", MIXED_TRAIN);
        let deadline = Some(Instant::now() + Duration::from_secs(30));
        let original_dir = dir.join("original");
        let mixed_dir = dir.join("mixed");
        fixed_intent(&original_dir, &old, deadline).unwrap();
        assert!(fixed_intent(&original_dir, &mixed, None).is_err());
        fixed_intent(&original_dir, &old, None).unwrap();
        fixed_intent(&mixed_dir, &mixed, deadline).unwrap();
        for wrong in [
            old,
            intent("s", "h", "j", MIXED_DRAW),
            intent("new", "h", "j", MIXED_TRAIN),
            intent("s", "new", "j", MIXED_TRAIN),
            intent("s", "h", "new", MIXED_TRAIN),
        ] {
            assert!(fixed_intent(&mixed_dir, &wrong, None).is_err());
        }
        fixed_intent(&mixed_dir, &mixed, None).unwrap();
        fixed_intent(&mixed_dir, &mixed, None).unwrap();
        assert_eq!(Endpoint::Original.path(), "/run/onesesh-tiny-host-v1.sock");
        assert_eq!(Endpoint::Mixed.path(), "/run/onesesh-tiny-host-v2.sock");
    }
}

#[cfg(test)]
mod staged_guard_tests {
 use super::*;
 #[test]
 fn mixed_first_send_without_guard_refuses_before_any_io(){
  assert!(require_resource_guard(Endpoint::Mixed,Some(Instant::now()),None).is_err());
  assert!(require_resource_guard(Endpoint::Original,Some(Instant::now()),None).is_ok());
 }
 #[test]
 fn mixed_collection_does_not_require_expired_start_authority(){
  // Collection has no start deadline and must not try to refresh one.
  assert!(require_resource_guard(Endpoint::Mixed,None,None).is_ok());
 }
}
