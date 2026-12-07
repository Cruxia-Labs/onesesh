//! Store-selected ownership only. Neither JSON nor a digest constructs this token.
use super::*;
use lab_core::{execution, investigator, investigator_tools, StateReader};

pub(crate) struct OwnedRequest {
    owner: investigator::InvestigatorRequestData,
    paid_session: Option<paid::EnrollmentDocument>,
    request_profile: Option<lab_core::context::FreshRequestProfile>,
    initial_request_sha256: String,
    allowance: u32,
    tool_policy: Option<investigator_tools::ToolPolicy>,
}
impl OwnedRequest {
    pub(crate) fn capture(
        reader: &impl StateReader,
        command: &lab_core::Envelope,
    ) -> Result<Option<Self>, LabError> {
        if command.command_type != "attempt.consume_start" {
            return Ok(None);
        }
        let id = command
            .payload
            .get("attempt_id")
            .and_then(Value::as_str)
            .ok_or_else(|| error("Fable start attempt missing"))?;
        let (_, attempt) = execution::attempt(reader, id)?;
        let (_, execution) = execution::execution(reader, &attempt.execution_id)?;
        if execution.resource_class != execution::ResourceClass::Investigator {
            return Ok(None);
        }
        investigator::require_execution_owner(reader, &execution, &attempt)?;
        let entity = reader
            .entity(&format!("investigator_request:{}", execution.execution_id))?
            .ok_or_else(|| error("Fable owned request missing"))?;
        let owner: investigator::InvestigatorRequestData =
            serde_json::from_value(entity.data).map_err(storage)?;
        let (_, session) = investigator::session(reader, &owner.investigator_id)?;
        let (_, context) = investigator::retained_context(reader, &owner.context_id)?;
        let tool_policy = if owner.turn_index == 0 {
            context.policy.tool_policy.clone()
        } else {
            let turn = investigator_tools::private_request_source(
                reader,
                &owner.investigation_id,
                &owner.request_sha256,
            )?;
            if let Some(future) = turn.future_policy {
                Some(future.tool_policy)
            } else {
                Some(investigator_tools::batch(reader, &turn.batch_id)?.1.policy)
            }
        };
        let paid_session = paid::scope_binding(reader, &execution.scope_id)?
            .map(|b| paid::enrollment(reader, &b.enrollment_id).map(|(_, d)| d.document))
            .transpose()?;
        Ok(Some(Self {
            owner,
            paid_session,
            request_profile: context.policy.request_profile,
            initial_request_sha256: context.request_sha256,
            allowance: session.allowance,
            tool_policy,
        }))
    }
    pub(super) fn paid_session(&self) -> Option<&paid::EnrollmentDocument> {
        self.paid_session.as_ref()
    }
    pub(crate) fn kimi_session(
        &self,
        raw: &[u8],
        effect: &a::EffectBinding,
    ) -> Result<&paid::EnrollmentDocument, LabError> {
        let d = self
            .paid_session
            .as_ref()
            .ok_or_else(|| error("Kimi paid enrollment missing"))?;
        let paid::Selection::KimiSessionProviderV1 {
            investigator_id,
            context_id,
            initial_request_sha256,
            maximum_turns,
            maximum_output_tokens,
            ..
        } = &d.selection
        else {
            return Err(error("Kimi session enrollment required"));
        };
        let a::Effect::Provider {
            instrument,
            request_bytes,
            maximum_output_tokens: requested_tokens,
        } = &effect.effect
        else {
            return Err(error("Kimi investigator provider effect required"));
        };
        need(self.request_profile.is_some_and(|p| p.is_kimi_session()), "Kimi session request profile missing")?;
        if self.owner.turn_index == 0 {
            crate::provider::kimi_session_opening_terms(raw, effect.reservation_nano_usd)?;
        }
        let n = crate::provider::owned_kimi_session_terms(raw, effect.reservation_nano_usd, self.request_profile)?;
        need(
            instrument.profile == lab_core::provider::CAPPED_KIMI_SESSION
                && instrument.route == "openrouter_inferencenet"
                && effect.resource_class == execution::ResourceClass::Investigator
                && effect.specification_sha256 == self.owner.specification_sha256
                && effect.instrument_sha256 == self.owner.instrument_sha256
                && effect.request_sha256 == self.owner.request_sha256
                && self.owner.request_sha256 == sha(raw)
                && self.owner.route == instrument.route
                && self.owner.model == instrument.model
                && self.owner.continuation_format == instrument.continuation_format
                && self.owner.investigator_id == *investigator_id
                && self.owner.context_id == *context_id
                && self.initial_request_sha256 == *initial_request_sha256
                && self.owner.request_bytes == raw.len() as u64
                && *request_bytes == self.owner.request_bytes
                && *request_bytes <= d.maximum_request_bytes
                && n == *requested_tokens
                && n <= *maximum_output_tokens
                && self.allowance <= *maximum_turns
                && self.owner.turn_index < self.allowance
                && (self.owner.turn_index == 0) == self.owner.prepared_turn_id.is_none()
                && (self.owner.turn_index == 0)
                    == (effect.request_sha256 == *initial_request_sha256),
            "Kimi request, turn, owner or admission bounds differ",
        )?;
        // Parse only the tools subtree. Price fields in the original request use exact decimal lexemes.
        #[derive(serde::Deserialize)]
        struct ToolList {
            tools: Option<Value>,
        }
        let wire: ToolList = serde_json::from_slice(raw).map_err(storage)?;
        let expected = self
            .tool_policy
            .as_ref()
            .map(|p| lab_context::continuation::catalog(p, &instrument.route))
            .transpose()
            .map_err(storage)?;
        need(
            wire.tools == expected,
            "Kimi tools differ from owned tool policy",
        )?;
        Ok(d)
    }
    pub(super) fn verify_session(
        &self,
        d: &paid::EnrollmentDocument,
        raw: &[u8],
        effect: &a::EffectBinding,
    ) -> Result<(), LabError> {
        let paid::Selection::SessionProvider {
            investigator_id,
            context_id,
            initial_request_sha256,
            maximum_turns,
            maximum_output_tokens,
            ..
        } = &d.selection
        else {
            return Err(error("Fable paid session absent"));
        };
        need(
            self.owner.specification_sha256 == effect.specification_sha256
                && self.owner.instrument_sha256 == effect.instrument_sha256
                && self.owner.request_sha256 == effect.request_sha256
                && effect.resource_class == execution::ResourceClass::Investigator,
            "Fable session effect differs",
        )?;
        d.fable_window_offset(self.owner.turn_index, &effect.request_sha256)?;
        if d.fable_window.is_some() && self.owner.turn_index >= self.allowance {
            return Err(error("Fable investigator response allowance exhausted"));
        }
        self.verify_selection(
            &OwnedSessionSelection {
                investigator_id: investigator_id.clone(),
                context_id: context_id.clone(),
                maximum_turns: *maximum_turns,
            },
            initial_request_sha256,
            d.maximum_request_bytes,
            *maximum_output_tokens,
            raw,
        )
    }
    pub(super) fn verify(
        &self,
        p: &Policy,
        raw: &[u8],
        effect: &a::EffectBinding,
    ) -> Result<(), LabError> {
        need(
            self.owner.specification_sha256 == effect.specification_sha256
                && self.owner.instrument_sha256 == effect.instrument_sha256
                && effect.resource_class == execution::ResourceClass::Investigator
                && self.owner.request_sha256 == effect.request_sha256,
            "Fable owned effect differs",
        )?;
        self.verify_selection(
            p.owned_session
                .as_ref()
                .ok_or_else(|| error("Fable session selection missing"))?,
            &p.request_sha256,
            p.maximum_request_bytes,
            p.maximum_output_tokens,
            raw,
        )
    }
    fn verify_selection(
        &self,
        selected: &OwnedSessionSelection,
        initial: &str,
        maximum_bytes: u64,
        tokens: u32,
        raw: &[u8],
    ) -> Result<(), LabError> {
        need(
            self.owner.investigator_id == selected.investigator_id
                && self.owner.context_id == selected.context_id
                && self.initial_request_sha256 == initial
                && self.allowance <= selected.maximum_turns
                && self.owner.turn_index < selected.maximum_turns
                && self.owner.route == "anthropic_direct"
                && self.owner.model == "claude-fable-5-1"
                && self.owner.continuation_format == "anthropic_messages_v1"
                && self.owner.request_sha256 == sha(raw)
                && self.owner.request_bytes == raw.len() as u64
                && raw.len() as u64 <= maximum_bytes,
            "Fable exact owned session/request differs",
        )?;
        if self.owner.turn_index == 0 {
            need(
                self.owner.prepared_turn_id.is_none(),
                "Fable first turn is prepared continuation",
            )?;
            forecast(raw, initial, tokens)?;
        } else {
            need(
                self.owner.prepared_turn_id.is_some(),
                "Fable later turn has no owned preparation",
            )?;
            provider_release::validate_live_request("anthropic_direct", raw)?;
            let v = crate::provider::private_json(raw)?;
            need(
                v.as_object().is_some_and(|o| o.len() == 6)
                    && v["max_tokens"] == json!(tokens)
                    && v["system"].as_str().is_some_and(|s| !s.is_empty())
                    && v["messages"].as_array().is_some_and(|m| m.len() >= 3),
                "Fable owned continuation fields differ",
            )?;
        }
        let tool_policy = self
            .tool_policy
            .as_ref()
            .ok_or_else(|| error("Fable owned tool policy missing"))?;
        let prediction = tool_policy.schema_version == 4
            && tool_policy.profile == investigator_tools::prediction::PROFILE;
        let evidence_only = tool_policy.schema_version == 1
            && tool_policy.profile == investigator_tools::PROFILE
            && !tool_policy.evidence_grant_ids.is_empty()
            && tool_policy.executions.is_empty()
            && tool_policy.experiment_permit_ids.is_empty()
            && tool_policy.record_ids.is_empty();
        let study = investigator_tools::study::validate_policy(tool_policy);
        need(prediction || evidence_only || study, "Fable owned forecast tool policy differs")?;
        let catalog =
            lab_context::continuation::catalog(tool_policy, "anthropic_direct").map_err(storage)?;
        need(
            crate::provider::private_json(raw)?["tools"] == catalog,
            "Fable request differs from owned tool catalog",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    include!("study_paid_opening_tests.rs");
    fn sample(turn: u32) -> (Policy, OwnedRequest, Vec<u8>, a::EffectBinding) {
        let (p, _, _) = super::super::tests::session_fixture();
        let tool_policy = investigator_tools::ToolPolicy {
            schema_version: 4,
            profile: investigator_tools::prediction::PROFILE.into(),
            evidence_grant_ids: vec!["source".into()],
            executions: vec![investigator_tools::ExecutionReadScope {
                execution_id: "observed".into(),
                grant_ids: vec!["result".into()],
            }],
            max_result_bytes: 1024,
            experiment_permit_ids: vec![],
            record_ids: vec![],
        };
        let raw = record(&json!({"model":"claude-fable-5-1","stream":false,"max_tokens":512,
            "system":"Generated only.","messages":[{"role":"user","content":"Question"},
            {"role":"assistant","content":[{"type":"tool_use","id":"call","name":"experiment_result","input":{}}]},
            {"role":"user","content":[{"type":"tool_result","tool_use_id":"call","content":"Generated result"}]}],
            "tools":lab_context::continuation::catalog(&tool_policy,"anthropic_direct").unwrap()})).unwrap();
        let owner: investigator::InvestigatorRequestData = serde_json::from_value(json!({
            "schema_version":1,"investigator_id":"investigator","investigator_version":3,"investigation_id":"research",
            "human_session_id":"human","context_id":"context","context_version":1,"route":"anthropic_direct",
            "model":"claude-fable-5-1","continuation_format":"anthropic_messages_v1","request_sha256":sha(&raw),
            "request_bytes":raw.len(),"context_manifest_sha256":"a".repeat(64),"context_manifest_bytes":100,
            "execution_id":"execution","attempt_id":"attempt","specification_sha256":"b".repeat(64),
            "instrument_sha256":"c".repeat(64),"provider_receipt":"not_received","turn_index":turn,"prepared_turn_id":"prepared"
        })).unwrap();
        let effect: a::EffectBinding = serde_json::from_value(json!({
            "specification_sha256":owner.specification_sha256,"instrument_sha256":owner.instrument_sha256,
            "request_sha256":sha(&raw),"resource_class":"investigator","reservation_nano_usd":p.reservation_nano_usd,
            "effect":{"kind":"provider","instrument":{"schema_version":1,"profile":"investigator_provider_bridge_v1","transport_profile":"fixed_fixture_v1",
            "route":"anthropic_direct","model":"claude-fable-5-1","continuation_format":"anthropic_messages_v1",
            "timeout_seconds":30,"adapter_release_sha256":"5".repeat(64)},"request_bytes":raw.len(),"maximum_output_tokens":512}
        })).unwrap();
        let token = OwnedRequest {
            owner,
            request_profile: None,
            paid_session: None,
            initial_request_sha256: p.request_sha256.clone(),
            allowance: 3,
            tool_policy: Some(tool_policy),
        };
        (p, token, raw, effect)
    }
    #[test]
    fn kimi_start_binds_initial_and_tool_followup_to_one_owner_and_exact_granted_catalog() {
        for (turn, disable_web) in [(0,false),(1,false),(0,true),(1,true)] {
            let (_, mut owned, _, mut effect) = sample(turn);
            let route = "openrouter_inferencenet";
            let catalog =
                lab_context::continuation::catalog(owned.tool_policy.as_ref().unwrap(), route)
                    .unwrap();
            let mut packet = json!({"model":"moonshotai/kimi-k3","stream":false,"max_tokens":16,"messages":[{"role":"user","content":"Question"}],
                "provider":{"only":["InferenceNet"],"allow_fallbacks":false,"require_parameters":true,"data_collection":"deny",
                "max_price":{"prompt":0.5,"completion":22}},"tools":catalog});
            use lab_core::context::FreshRequestProfile::*;
            owned.request_profile = Some(if disable_web { KimiSessionMaxPriceWebOffV2 } else { KimiSessionMaxPriceV1 });
            if disable_web {
                packet["plugins"] = json!([{"id":"web","enabled":false}]);
            }
            let first = sha(&serde_json::to_vec(&packet).unwrap());
            if turn > 0 {
                let m = packet["messages"].as_array_mut().unwrap();
                m.push(json!({"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"experiment_result","arguments":"{}"}}]}));
                m.push(json!({"role":"tool","tool_call_id":"c1","content":"complete result"}));
            }
            let raw = serde_json::to_vec(&packet).unwrap();
            owned.owner.route = route.into();
            owned.owner.model = "moonshotai/kimi-k3".into();
            owned.owner.continuation_format = "openai_chat_v1".into();
            owned.owner.request_bytes = raw.len() as u64;
            owned.owner.request_sha256 = sha(&raw);
            owned.owner.prepared_turn_id = (turn > 0).then(|| "prepared".into());
            owned.initial_request_sha256 = first.clone();
            owned.paid_session=Some(serde_json::from_value(json!({"schema_version":1,"profile":paid::PROFILE,"generation":"g","handoff_id":"h",
                "activation_id":"a".repeat(64),"activation_current_version":1,"budget_id":"budget","released_authority_nano_usd":3000000,
                "retained_spent_floor_nano_usd":"0","retained_hold_floor_nano_usd":"0","exposure_mapping_sha256":"b".repeat(64),
                "source_inventory_sha256":"e".repeat(64),"account_reference":"generated-account","sender_config_sha256":"d".repeat(64),
                "cost_policy_sha256":"e".repeat(64),"maximum_reservation_nano_usd":1000000,"aggregate_reservation_nano_usd":3000000,
                "maximum_timeout_seconds":60,"maximum_request_bytes":65536,"valid_from_unix_seconds":1,"valid_until_unix_seconds":60,
                "selection":{"kind":"kimi_session_provider_v1","capability_id":"k","target_enrollment_sha256":"b".repeat(64),"adapter_release_sha256":"5".repeat(64),
                "maximum_output_tokens":512,"issuer_sha256":"d".repeat(64),"issuer_aggregate_reservation_nano_usd":3000000,"investigator_id":"investigator",
                "context_id":"context","initial_request_sha256":first,"maximum_turns":3}})).unwrap());
            let a::Effect::Provider {
                instrument,
                request_bytes,
                maximum_output_tokens,
            } = &mut effect.effect
            else {
                panic!("provider")
            };
            instrument.route = route.into();
            instrument.model = owned.owner.model.clone();
            instrument.continuation_format = owned.owner.continuation_format.clone();
            instrument.schema_version = 4;
            instrument.profile = lab_core::provider::CAPPED_KIMI_SESSION.into();
            *request_bytes = raw.len() as u64;
            *maximum_output_tokens = 16;
            effect.request_sha256 = sha(&raw);
            owned.kimi_session(&raw, &effect).unwrap();
            {
                let (_, mut retained, _, _) = sample(turn);
                retained.request_profile = owned.request_profile;
                retained.owner = owned.owner.clone();
                retained.paid_session = owned.paid_session.clone();
                retained.initial_request_sha256 = owned.initial_request_sha256.clone();
                retained.allowance = owned.allowance;
                retained.tool_policy = owned.tool_policy.clone();
                crate::execution::check_kimi_owned_snapshot_fixture(retained, &raw, effect.clone());
            }
            owned.owner.context_id = "elsewhere".into();
            assert!(owned.kimi_session(&raw, &effect).is_err());
            owned.owner.context_id = "context".into();
            owned.tool_policy = None;
            assert!(owned.kimi_session(&raw, &effect).is_err());
        }
    }
    #[test]
    fn evidence_only_start_binds_lookup_and_complete_result_to_the_registered_owner() {
        let (_, mut owned, _, _) = sample(0);
        let mut policy = owned.tool_policy.clone().unwrap();
        policy.schema_version = 1;
        policy.profile = investigator_tools::PROFILE.into();
        policy.executions.clear();
        let selected = OwnedSessionSelection {
            investigator_id: owned.owner.investigator_id.clone(),
            context_id: owned.owner.context_id.clone(),
            maximum_turns: 6,
        };
        let mut wire = json!({"model":"claude-fable-5-1","stream":false,"max_tokens":4096,
            "system":"Forecast in message text.","messages":[{"role":"user","content":"Question"}],
            "tools":lab_context::continuation::catalog(&policy,"anthropic_direct").unwrap()});
        let initial = sha(&record(&wire).unwrap());
        owned.initial_request_sha256 = initial.clone();
        owned.tool_policy = Some(policy.clone());
        for turn in [0, 1] {
            if turn == 1 {
                let messages = wire["messages"].as_array_mut().unwrap();
                messages.push(json!({"role":"assistant","content":[{"type":"tool_use","id":"lookup-1",
                    "name":"evidence_lookup","input":{"grant_id":"source"}}]}));
                messages.push(json!({"role":"user","content":[{"type":"tool_result","tool_use_id":"lookup-1",
                    "content":"Complete generated evidence, including the final observation."}]}));
            }
            let raw = record(&wire).unwrap();
            owned.owner.turn_index = turn;
            owned.owner.prepared_turn_id = (turn > 0).then(|| "prepared".into());
            owned.owner.request_sha256 = sha(&raw);
            owned.owner.request_bytes = raw.len() as u64;
            let verify = |r: &OwnedRequest, bytes: &[u8]| r.verify_selection(&selected, &initial, 65536, 4096, bytes);
            verify(&owned, &raw).unwrap();
            owned.owner.context_id = "another-context".into();
            assert!(verify(&owned, &raw).is_err());
            owned.owner.context_id = selected.context_id.clone();
            let wrong = owned.tool_policy.as_mut().unwrap();
            wrong.evidence_grant_ids.push("not-supplied".into());
            assert!(verify(&owned, &raw).is_err());
            owned.tool_policy = Some(policy.clone());
            owned.tool_policy.as_mut().unwrap().executions.push(
                investigator_tools::ExecutionReadScope { execution_id: "unexpected".into(), grant_ids: vec![] });
            assert!(verify(&owned, &raw).is_err());
            owned.tool_policy = Some(policy.clone());
            if turn > 0 {
                let mut truncated = wire.clone();
                truncated["messages"][2]["content"][0]["content"] = json!("Incomplete");
                assert!(verify(&owned, &record(&truncated).unwrap()).is_err());
                owned.owner.prepared_turn_id = None;
                assert!(verify(&owned, &raw).is_err());
            }
        }
    }
    #[test]
    fn owned_lookup_and_revision_turns_bind_exact_bytes_catalog_and_session() {
        // Pure contract fixtures, not tokens acquired from a live Store.
        for turn in [1, 2] {
            let (p, token, raw, effect) = sample(turn);
            token.verify(&p, &raw, &effect).unwrap();
            assert!(forecast(&raw, &sha(&raw), 512).is_err());
            let mut v: Value = serde_json::from_slice(&raw).unwrap();
            v["tools"][0]["input_schema"] = json!({"type":"object"});
            let altered = record(&v).unwrap();
            assert!(token.verify(&p, &altered, &effect).is_err());
        }
    }
    #[test]
    fn recovered_turn_requires_the_new_ceiling_and_retained_owner() {
        let (policy, mut token, raw, _) = sample(3);
        let mut selection = policy.owned_session.unwrap();
        selection.maximum_turns = 5;
        token.allowance = 5;
        let mut request: Value = serde_json::from_slice(&raw).unwrap();
        request["max_tokens"] = json!(4096);
        let rebuilt = record(&request).unwrap();
        token.owner.request_sha256 = sha(&rebuilt);
        token.owner.request_bytes = rebuilt.len() as u64;
        let check = |selection, ceiling, bytes: &[u8]| {
            token.verify_selection(selection, &policy.request_sha256, 16384, ceiling, bytes)
        };
        check(&selection, 4096, &rebuilt).unwrap();
        assert!(check(&selection, 512, &rebuilt).is_err());
        assert!(check(&selection, 4096, &raw).is_err());
        let narrower = OwnedSessionSelection {
            investigator_id: selection.investigator_id.clone(),
            context_id: selection.context_id.clone(),
            maximum_turns: 3,
        };
        assert!(check(&narrower, 4096, &rebuilt).is_err());
    }
    #[test]
    fn owned_future_policy_admits_exact_existing_experiment_permit_catalog() {
        let (p, mut token, raw, mut effect) = sample(1);
        token
            .tool_policy
            .as_mut()
            .unwrap()
            .experiment_permit_ids
            .push("admitted-permit".into());
        let mut request: Value = serde_json::from_slice(&raw).unwrap();
        request["tools"] = lab_context::continuation::catalog(
            token.tool_policy.as_ref().unwrap(),
            "anthropic_direct",
        )
        .unwrap();
        assert!(request["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "submit_experiment"));
        let raw = record(&request).unwrap();
        token.owner.request_sha256 = sha(&raw);
        token.owner.request_bytes = raw.len() as u64;
        effect.request_sha256 = sha(&raw);
        token.verify(&p, &raw, &effect).unwrap();
        token
            .tool_policy
            .as_mut()
            .unwrap()
            .experiment_permit_ids
            .clear();
        assert!(token.verify(&p, &raw, &effect).is_err());
    }
    #[test]
    fn owned_selection_rejects_wrong_owner_anchor_turn_and_preparation() {
        for fault in 0..7 {
            let (p, mut token, raw, effect) = sample(1);
            match fault {
                0 => token.owner.investigator_id = "other".into(),
                1 => token.owner.context_id = "other".into(),
                2 => token.initial_request_sha256 = "f".repeat(64),
                3 => token.owner.turn_index = 3,
                4 => token.owner.prepared_turn_id = None,
                5 => token.allowance = 4,
                _ => token.owner.instrument_sha256 = "f".repeat(64),
            }
            assert!(token.verify(&p, &raw, &effect).is_err(), "{fault}");
        }
    }
}

#[cfg(test)]
mod custody_tests {
    use super::*;
    struct Empty;
    impl StateReader for Empty {
        fn entity(&self, _: &str) -> Result<Option<lab_core::Entity>, LabError> {
            Ok(None)
        }
    }
    #[test]
    fn caller_request_metadata_cannot_construct_owned_selection() {
        let command = lab_core::Envelope {
            schema_version: 2,
            command_id: "caller".into(),
            command_type: "attempt.consume_start".into(),
            expected_head: None,
            payload: json!({"attempt_id":"absent","worker_id":"worker"}),
            preconditions: BTreeMap::new(),
        };
        assert!(OwnedRequest::capture(&Empty, &command).is_err());
    }
}

/// Feature-only validation observer for connected inert Store tests. It returns
/// no ownership token, cost qualification, start guard or dispatch capability.
#[cfg(feature = "activation-test-fixtures")]
impl Store {
    pub fn check_fable_owned_request_fixture(
        &self,
        command: &lab_core::Envelope,
        investigator: &str,
        context: &str,
        initial: &str,
        maximum_turns: u32,
        maximum_bytes: u64,
        tokens: u32,
    ) -> Result<(), LabError> {
        let reader = crate::SqlReader(&self.connection);
        let owned = OwnedRequest::capture(&reader, command)?
            .ok_or_else(|| error("fixture owned selection absent"))?;
        let verified = match self.execution_admission(command)? {
            crate::execution::ExecutionAdmission::Pending(snapshot) => snapshot.verify()?,
            _ => return Err(error("fixture expected a fresh start")),
        };
        let raw = verified
            .fixture_verified_request_bytes()
            .ok_or_else(|| error("fixture request absent"))?;
        owned.verify_selection(
            &OwnedSessionSelection {
                investigator_id: investigator.into(),
                context_id: context.into(),
                maximum_turns,
            },
            initial,
            maximum_bytes,
            tokens,
            raw,
        )
    }
}

#[cfg(feature = "activation-test-fixtures")]
impl Store {
    /// Validation-only test observer of the same pre-reservation core gate.
    pub fn check_fable_paid_selection_fixture(
        &self,
        selection: &paid::Selection,
        investigation: &str,
        request: &str,
        new_execution: bool,
    ) -> Result<(), LabError> {
        paid::check_owned_provider_current(
            selection,
            &crate::SqlReader(&self.connection),
            investigation,
            request,
            new_execution,
        )
    }
}


#[cfg(test)]
impl OwnedRequest {
    pub(crate) fn attach_generated_effect(&mut self, spec: &str, instrument: &str) {
        self.owner.specification_sha256 = spec.into();
        self.owner.instrument_sha256 = instrument.into();
    }
}
