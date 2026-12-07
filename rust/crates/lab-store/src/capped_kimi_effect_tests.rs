use super::*;
use lab_accounting::Money;
use lab_core::provider::{BRIDGE_PROFILE, CAPPED_KIMI_FIRST_TURN, CAPPED_KIMI_SESSION};
use serde_json::json;

const WIRE: &str = r#"{"model":"moonshotai/kimi-k3","stream":false,"max_tokens":512,"messages":[{"role":"user","content":"generated"}],"provider":{"only":["InferenceNet"],"allow_fallbacks":false,"require_parameters":true,"data_collection":"deny","max_price":{"prompt":0.5,"completion":22}}}"#;
const OUTPUT_CEILING: i64 = 11_264_000;

fn originals(
    store: &ArtifactStore,
    wire: &str,
    instrument_profile: &str,
) -> (core::ScopeEntry, core::Inputs) {
    let request = store.put(wire.as_bytes()).unwrap().sha256;
    let spec = store.put(b"generated specification").unwrap().sha256;
    let instrument = store.put(&serde_json::to_vec(&json!({
        "schema_version": match instrument_profile { CAPPED_KIMI_FIRST_TURN => 3, CAPPED_KIMI_SESSION => 4, _ => 2 },
        "profile":instrument_profile,"route":"openrouter_inferencenet","model":"moonshotai/kimi-k3",
        "continuation_format":"openai_chat_v1","transport_profile":"live_http_once_v1",
        "account_reference":"generated-account","adapter_release_sha256":"a".repeat(64),"timeout_seconds":60,
    })).unwrap()).unwrap().sha256;
    let resource = core::ResourceClass::Investigator;
    let entry = core::ScopeEntry {
        specification_sha256: spec.clone(),
        instrument_sha256: instrument.clone(),
        request_sha256: request.clone(),
        resource_class: resource,
        maximum_reservation_nano_usd: Money::new(OUTPUT_CEILING).unwrap(),
        grant_ids: vec![],
        source_model_id: None,
        remote_tiny_transport: None,
    };
    let inputs = core::Inputs::Objects {
        specification_sha256: spec,
        instrument_sha256: instrument,
        request_sha256: request,
        grant_bindings: vec![],
        resource_class: resource,
        source_model: None,
    };
    (entry, inputs)
}

#[test]
fn capped_effect_checks_original_prices_identity_and_reservation_but_refuses_start() {
    let root = tempfile::tempdir().unwrap();
    let store = ArtifactStore::create(&root.path().join("public")).unwrap();
    let private = ArtifactStore::create(&root.path().join("private")).unwrap();
    let (mut entry, inputs) = originals(&store, WIRE, CAPPED_KIMI_FIRST_TURN);
    let effect = derive_effect(&entry, &inputs, &store, &private, None, &BTreeMap::new()).unwrap();
    assert_eq!(effect.instrument_sha256, entry.instrument_sha256);
    assert_eq!(effect.request_sha256, entry.request_sha256);
    assert_eq!(effect.reservation_nano_usd.get(), OUTPUT_CEILING);
    let lab_core::activation::Effect::Provider {
        instrument,
        maximum_output_tokens,
        request_bytes,
    } = effect.effect
    else {
        panic!("expected provider effect");
    };
    assert_eq!(
        instrument.account_reference.as_deref(),
        Some("generated-account")
    );
    assert_eq!(maximum_output_tokens, 512);
    assert_eq!(request_bytes, WIRE.len() as u64);
    let start = Envelope {
        schema_version: 2,
        command_id: "start".into(),
        expected_head: None,
        preconditions: Default::default(),
        command_type: "attempt.consume_start".into(),
        payload: json!({}),
    };
    assert!(verify_provider_command(&start, verify_provider_inputs(&inputs, &store).unwrap().as_ref(), None, None, None)
        .unwrap_err()
        .to_string()
        .contains("separately qualified sender"));
    entry.maximum_reservation_nano_usd = Money::new(OUTPUT_CEILING - 1).unwrap();
    assert!(derive_effect(&entry, &inputs, &store, &private, None, &BTreeMap::new()).is_err());
    entry.maximum_reservation_nano_usd = Money::new(OUTPUT_CEILING).unwrap();
    entry.request_sha256 = "0".repeat(64);
    assert!(derive_effect(&entry, &inputs, &store, &private, None, &BTreeMap::new()).is_err());
    for wrong in [
        WIRE.replace("0.5", "0.50000000000000001"),
        WIRE.replace(
            "false,\"require_parameters\"",
            "true,\"require_parameters\"",
        ),
        WIRE.replace("\"role\":\"user\"", "\"role\":\"assistant\""),
        WIRE.replace("512", "513"),
    ] {
        let (entry, inputs) = originals(&store, &wrong, CAPPED_KIMI_FIRST_TURN);
        assert!(derive_effect(&entry, &inputs, &store, &private, None, &BTreeMap::new()).is_err());
    }
    let (entry, inputs) = originals(&store, WIRE, BRIDGE_PROFILE);
    assert!(derive_effect(&entry, &inputs, &store, &private, None, &BTreeMap::new()).is_err());
    let uncapped = WIRE.replace(r#","max_price":{"prompt":0.5,"completion":22}"#, "");
    let (entry, inputs) = originals(&store, &uncapped, CAPPED_KIMI_FIRST_TURN);
    assert!(derive_effect(&entry, &inputs, &store, &private, None, &BTreeMap::new()).is_err());
    let (entry, inputs) = originals(&store, &uncapped, BRIDGE_PROFILE);
    assert!(derive_effect(&entry, &inputs, &store, &private, None, &BTreeMap::new()).is_ok());
}

#[test]
fn capped_kimi_session_requires_exact_history_price_and_complete_owned_results() {
    let temp = tempfile::tempdir().unwrap();
    let public = ArtifactStore::create(&temp.path().join("public")).unwrap();
    let private = ArtifactStore::create(&temp.path().join("private")).unwrap();
    let followup = WIRE.replace(r#""content":"generated"}]"#, r#""content":"generated"},{"role":"assistant","content":null,"tool_calls":[{"id":"one","type":"function","function":{"name":"inspect","arguments":"{}"}}]},{"role":"tool","tool_call_id":"one","content":"result"},{"role":"user","content":"comparison"}]"#);
    let derive = |bytes: &str, profile: &str| {
        let (entry, inputs) = originals(&public, bytes, profile);
        derive_effect(&entry, &inputs, &public, &private, None, &BTreeMap::new())
    };
    assert!(derive(WIRE, CAPPED_KIMI_SESSION).is_ok());
    assert!(derive(&followup, CAPPED_KIMI_SESSION).is_ok());
    assert!(derive(&followup, CAPPED_KIMI_FIRST_TURN).is_err());
    assert!(derive(&followup, BRIDGE_PROFILE).is_err());
    for wrong in [
        followup.replace(r#""allow_fallbacks":false"#, r#""allow_fallbacks":true"#),
        followup.replace("0.5", "0.50000000000000001"),
        followup.replace(r#""max_tokens":512"#, r#""max_tokens":513"#),
        followup.replace(r#""tool_call_id":"one""#, r#""tool_call_id":"two""#),
        followup.replace(r#""role":"assistant""#, r#""role":"assistant","refusal":"decline""#),
        followup.replace(r#",{"role":"tool","tool_call_id":"one","content":"result"}"#, ""),
    ] {
        assert!(derive(&wrong, CAPPED_KIMI_SESSION).is_err());
    }
}

pub(crate) fn check_kimi_owned_snapshot_fixture(
    mut owner: crate::fable_policy::OwnedRequest,
    raw: &[u8],
    mut effect: lab_core::activation::EffectBinding,
) {
    use lab_core::activation as a;
    use serde_json::json;
    let root = tempfile::tempdir().unwrap();
    let mut store = Store::create(&root.path().join("lab.db"), "g").unwrap();
    let artifact = &store.artifacts;
    let a::Effect::Provider { instrument, .. } = &mut effect.effect else {
        panic!("provider fixture")
    };
    instrument.transport_profile = lab_core::provider::LIVE_TRANSPORT_PROFILE.into();
    instrument.account_reference = Some("generated-account".into());
    effect.reservation_nano_usd = lab_accounting::Money::new(1_000_000).unwrap();
    effect.instrument_sha256 = artifact
        .put(&serde_json::to_vec(&instrument).unwrap())
        .unwrap()
        .sha256;
    effect.specification_sha256 = artifact.put(b"generated Kimi intervention").unwrap().sha256;
    assert_eq!(artifact.put(raw).unwrap().sha256, effect.request_sha256);
    owner.attach_generated_effect(&effect.specification_sha256, &effect.instrument_sha256);
    let (_, mut doc, fence, _, _) = crate::activation_provenance::generated_fixture();
    doc.schema_version = 6;
    doc.profile = a::KIMI_SESSION_COMPOSITE_PROFILE.into();
    doc.provenance_profile = "fixed_linux_retirement_v1".into();
    doc.handoff_id = "h".into();
    doc.target_generation = "g".into();
    doc.budget_id = "budget".into();
    doc.capabilities.push(serde_json::from_value(json!({"kind":"provider","capability_id":"k","route":instrument.route,
        "target_enrollment_sha256":"b".repeat(64),"model":instrument.model,"continuation_format":instrument.continuation_format,
        "adapter_release_sha256":instrument.adapter_release_sha256,"account_reference":instrument.account_reference,
        "cost_bound_policy_sha256":"d".repeat(64),"maximum_timeout_seconds":60,"maximum_request_bytes":65536,"maximum_output_tokens":512,
        "minimum_reservation_nano_usd":1000000,"maximum_reservation_nano_usd":1000000})).unwrap());
    let binding = a::ActiveBinding {
        handoff_id: doc.handoff_id.clone(),
        activation_id: "a".repeat(64),
        current_version: 1,
        capability_id: "k".into(),
        target_enrollment_sha256: "b".repeat(64),
        source_fence_fingerprint_sha256: "d".repeat(64),
    };
    let active = a::ActivationData {
        activation_id: binding.activation_id.clone(),
        document: doc,
        fence,
        origin_sha256: "f".repeat(64),
    };
    let inputs = core::Inputs::Objects {
        specification_sha256: effect.specification_sha256.clone(),
        instrument_sha256: effect.instrument_sha256.clone(),
        request_sha256: effect.request_sha256.clone(),
        resource_class: core::ResourceClass::Investigator,
        source_model: None,
        grant_bindings: vec![],
    };
    let command = Envelope {
        schema_version: 2,
        command_type: "attempt.consume_start".into(),
        command_id: "kimi-start".into(),
        expected_head: None,
        preconditions: Default::default(),
        payload: json!({"attempt_id":"attempt","worker_id":"worker"}),
    };
    let snapshot = |operational_start, fable_owned_request| ExecutionSnapshot {
        command: command.clone(),
        generation: "g".into(),
        artifacts: store.artifacts.clone(),
        private_artifacts: store.private_artifacts.clone(),
        inputs: inputs.clone(),
        operational_start,
        fable_owned_request,
        operational_scope: None,
        remote_tiny_transport: None,
        existing_host: None,
        staged_existing_host: false,
        private_request_sha256: None,
        tiny_archive_inputs: BTreeMap::new(),
    };
    // Exercise the historical provider verifier with the same request and the real pre-start
    // accounting shape. Missing historical activation must reject before any decision.
    struct Historical(BTreeMap<String, Entity>);
    impl StateReader for Historical {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.0.get(key).cloned())
        }
    }
    let money = effect.reservation_nano_usd;
    let ledger = lab_accounting::project_first_claim(
        &lab_accounting::new_first_execution("execution".into(), "attempt".into(), money).unwrap(),
    )
    .unwrap();
    let ex = json!({"execution_id":"execution","investigation_id":"research","budget_id":"budget","scope_id":"scope","scope_sha256":"b".repeat(64),
        "plan_sha256":"d".repeat(64),"specification_sha256":effect.specification_sha256,"instrument_sha256":effect.instrument_sha256,
        "request_sha256":effect.request_sha256,"resource_class":"investigator","reservation_nano_usd":money,
        "first_attempt_id":"attempt","current_attempt_id":"attempt","first_collection_id":null,"hard_conflict":false,
        "replication_of":null,"grant_bindings":[],"ledger":ledger});
    let attempt = json!({"attempt_id":"attempt","execution_id":"execution","status":"dispatching","worker_id":"worker",
        "consumption_command_id":null,"collection_id":null,"recovery_reason":null});
    let history = Historical(
        [
            ("execution:execution", "execution", ex),
            ("attempt:attempt", "attempt", attempt),
        ]
        .into_iter()
        .map(|(k, kind, data)| {
            (
                k.into(),
                Entity {
                    key: k.into(),
                    kind: kind.into(),
                    version: 2,
                    data,
                },
            )
        })
        .collect(),
    );
    let replay_error =
        verify_historical_provider(&command, &history, &inputs, &store.artifacts, Some(raw))
            .unwrap_err();
    assert!(
        replay_error
            .to_string()
            .contains("requires an owned operational activation"),
        "{replay_error}"
    );
    let bound = (
        a::AdmittedEffect {
            policy_selection: None,
            activation: binding,
            effect,
        },
        active,
    );
    assert!(snapshot(None, None).verify().is_err());
    assert!(snapshot(Some(bound.clone()), None).verify().is_err());
    let activation = bound.0.activation.clone();
    let mut verified = snapshot(Some(bound), Some(owner)).verify().unwrap();
    // A matching operational fence alone must never stand in for the fresh issuer.
    verified.fresh_start = Some(crate::activation::FreshStartProof {
        role_access:None,
        generation: "g".into(), request_hash: request_hash(&command).unwrap(), activation,
        sender_config_sha256:"d".repeat(64), expires:Instant::now()+START_LIFETIME, current_access:None,
    });
    let error = store
        .consume_start(verified)
        .err()
        .expect("fresh issuer and fence required");
    assert!(
        error
            .to_string()
            .contains("Kimi consume requires its own freshly acquired guard"),
        "{error}"
    );
    assert!(store.receipt("kimi-start").unwrap().is_none());
}
