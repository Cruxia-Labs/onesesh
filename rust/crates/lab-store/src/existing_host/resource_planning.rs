//! Offline source-linked planning using the same final acceptance package codec.
//! Retained observations are data, never fresh custody or execution authority.
use super::*;
use crate::{tiny_host_observer::ClientEnrollment, StoreInfo};
use serde_json::{json, Value};
/// Select only the validated paired member; the other composite target remains
/// bound by the same complete enrollment digest and per-capability hashes.
fn planning_paired_target<'a>(
    document: &'a lab_core::activation::ActivationDocument,
    enrollment: &'a crate::activation::Enrollment,
) -> Result<
    (
        &'a lab_core::activation::Capability,
        &'a crate::activation::TargetEnrollment,
    ),
    LabError,
> {
    use lab_core::activation;
    activation::validate_document(document)?;
    need(
        matches!(
            (document.schema_version, document.profile.as_str()),
            (3, activation::STAGED_TINY_PROFILE) | (4, activation::COMPOSITE_PROFILE)
        ),
        "paired activation required for planning",
    )?;
    need(
        enrollment.schema_version == 1
            && enrollment.profile == "linux_operational_enrollment_v1"
            && enrollment.handoff_id == document.handoff_id
            && enrollment.source_records_sha256 == document.obligation_mapping_sha256
            && enrollment.targets.len() == document.capabilities.len()
            && sagrada_lab::sha256(&record(enrollment)?) == document.enrollment_sha256,
        "planning enrollment differs from committed activation",
    )?;
    let mut ids = std::collections::BTreeSet::new();
    for target in &enrollment.targets {
        need(
            ids.insert(target.capability_id.as_str()),
            "duplicate planning target",
        )?;
        let member = document
            .capabilities
            .iter()
            .find(|c| c.id() == target.capability_id)
            .ok_or_else(|| invalid("unknown planning target capability"))?;
        need(
            crate::activation::target_sha256(target)? == member.target(),
            "planning target capability hash differs",
        )?;
    }
    let member = document
        .capabilities
        .iter()
        .find(|c| {
            matches!(
                c,
                activation::Capability::Tiny {
                    evaluation_release_sha256: Some(_),
                    ..
                }
            )
        })
        .ok_or_else(|| invalid("paired activation required for planning"))?;
    let target = enrollment
        .targets
        .iter()
        .find(|t| t.capability_id == member.id())
        .ok_or_else(|| invalid("planning paired target missing"))?;
    Ok((member, target))
}

impl Store {
    pub fn stage_staged_resource_package_plan(
        &mut self,
        expected: &StoreInfo,
        response_bytes: &[u8],
        client_bytes: &[u8],
        configuration_bytes: &[u8],
        window_bytes: &[u8],
        sender_bytes: &[u8],
        enrollment_bytes: &[u8],
    ) -> Result<serde_json::Value, LabError> {
        need(
            response_bytes.len() <= 1024 * 1024
                && client_bytes.len() <= 131072
                && configuration_bytes.len() <= 131072
                && window_bytes.len() <= 32768
                && sender_bytes.len() <= 131072
                && enrollment_bytes.len() <= 131072,
            "planning inputs exceed bounds",
        )?;
        let before = self.info()?;
        let pause = self
            .entity("lab:control")?
            .ok_or_else(|| invalid("planning requires pause"))?;
        need(
            &before == expected && pause.data == json!({"paused":true}),
            "planning Store tip or pause differs",
        )?;
        let client: ClientEnrollment = parse(client_bytes)?;
        crate::tiny_host_observer::verify_retained_v6(response_bytes, &client)?;
        let response: crate::tiny_host_observer::ObservedResponse = parse(response_bytes)?;
        let config: CollectorConfigurationV3 = parse(configuration_bytes)?;
        let binding = config.storage_binding()?;
        let window: lab_core::existing_host::operating_window::Binding = parse(window_bytes)?;
        window.validate()?;
        let enrollment: crate::activation::Enrollment = parse(enrollment_bytes)?;
        let inspection_bytes =
            crate::tiny_host_observer::window_inspection_bytes(&response, &client)?;
        let inspection = operating_window_inspection::inspect(
            &inspection_bytes,
            &response.generation,
            &response.boot_id,
        )?;
        need(
            inspection.selected_start_binding() == window,
            "planned window differs from retained selected window",
        )?;
        let sender = crate::tiny_release::MixedSenderConfig::parse(sender_bytes)?;
        let (_, activation) = lab_core::activation::current(&SqlReader(&self.connection))?
            .ok_or_else(|| invalid("committed activation required for planning"))?;
        let (member, target) = planning_paired_target(&activation.document, &enrollment)?;
        let lab_core::activation::Capability::Tiny {
            target_enrollment_sha256,
            adapter_release_sha256,
            evaluation_release_sha256: Some(draw),
            ..
        } = member
        else {
            return Err(invalid("paired activation required for planning"));
        };
        need(
            config.legacy.handoff_id == activation.document.handoff_id
                && config.legacy.collector_release_sha256 == client.collector_release_sha256
                && client.activation_sha256 == activation.activation_id
                && client.target_sha256 == *target_enrollment_sha256
                && config.legacy.activation_id == activation.activation_id
                && config.legacy.target_enrollment_sha256 == *target_enrollment_sha256
                && config.legacy.channel_enrollment_sha256 == sagrada_lab::sha256(client_bytes)
                && client.generation == before.generation
                && window.generation == before.generation
                && sender.training_release.release_sha256 == *adapter_release_sha256
                && sender.draw_release.release_sha256 == *draw,
            "planning current activation, source or configuration differs",
        )?;
        need(
            record(&enrollment)? == enrollment_bytes
                && sagrada_lab::sha256(enrollment_bytes) == activation.document.enrollment_sha256
                && sagrada_lab::sha256(&record(target)?) == *target_enrollment_sha256
                && target.adapter_config.sha256 == sagrada_lab::sha256(sender_bytes)
                && target.work_root.path == sender.work_root,
            "planning sender does not match committed target enrollment",
        )?;
        need(
            config.geometry.artifacts.allocation.identity
                == self.artifacts.root_identity().map_err(storage)?
                && config.geometry.provider_private.allocation.identity
                    == self.private_artifacts.root_identity().map_err(storage)?
                && config.geometry.legacy_private.allocation.identity
                    == self.private_archives.root_identity().map_err(storage)?
                && client
                    .supervised_scope_selection
                    .as_ref()
                    .is_some_and(|selected| {
                        selected.authority_reference.sha256
                            == config.legacy.standing_authority_sha256
                    }),
            "planning roots or authority selection differ",
        )?;
        let retained = self
            .private_archives
            .partitioned_publication_status()
            .map_err(storage)?;
        need(
            retained.plan == config.legacy.storage,
            "planning legacy allocation differs",
        )?;
        let sender_sha = sagrada_lab::sha256(sender_bytes);
        let package = resource_closure::plan_resource_package_from_retained(
            &response,
            &client,
            &config.geometry,
            &retained.stable_identity_sha256,
            &window,
            &sender_sha,
        )?;
        let installed = resource_closure::plan_installed_worker_contract(&response, &sender_sha)?;
        let reference = self.private_archives.put(&package).map_err(storage)?;
        need(
            self.info()? == before && self.entity("lab:control")? == Some(pause),
            "planning changed Store tip; retain published package",
        )?;
        Ok(
            json!({"schema_version":1,"profile":"staged_resource_package_planning_v1","store":before,"resource_package":lab_core::decode_record_json(&package)?,"resource_package_reference":reference,"storage_binding":binding,"installed_worker":installed,"activation_id":activation.activation_id,"canonical_transition":false,"fresh_custody":false,"execution_authority":false,"financial_authority":false}),
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn planning_fixture(
        composite: bool,
    ) -> (
        lab_core::activation::ActivationDocument,
        crate::activation::Enrollment,
    ) {
        let mut doc: lab_core::activation::ActivationDocument = serde_json::from_str(r#"{"budget_id":"generated-budget","capabilities":[{"adapter_release_sha256":"37d3f8e390367845fb6fc072ef0f3f164a466d1a4e4164ce37dd589883fc3dbb","capability_id":"tiny-paired-supervised-v1","evaluation_release_sha256":"76dede7c0f35d2b12ce93bf3ea4fee92ba537777deab6512c39e32e7871b9692","kind":"tiny","maximum_input_bytes":16777216,"maximum_output_bytes":16777216,"maximum_reservation_nano_usd":0,"maximum_timeout_seconds":600,"target_enrollment_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"account_reference":"wrkspc_01N8EiYTvRj5NZVM3QAMrgQP","adapter_release_sha256":"1d8b695a60cb3a2c97d8c4f9f10ba8449e6cddc1aed10ce59fab0f74b0324221","capability_id":"fable-owned-investigator-v1","continuation_format":"anthropic_messages_v1","cost_bound_policy_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","kind":"provider","maximum_output_tokens":512,"maximum_request_bytes":4194304,"maximum_reservation_nano_usd":11028160000,"maximum_timeout_seconds":600,"minimum_reservation_nano_usd":11028160000,"model":"claude-fable-5-1","route":"anthropic_direct","target_enrollment_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"capture_manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","custody_index_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","enrollment_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","handoff_id":"f8ba5ad2b4f828627da2987245237311a4c9f6e03935e2555e4134d79c6fcef2","obligation_mapping_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","profile":"legacy_operational_activation_staged_composite_v4","provenance_profile":"fixed_linux_retirement_v1","retirement_completion_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","retirement_plan_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","retirement_receipt_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":4,"source_authority_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","target_generation":"generated-planning","target_release_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","target_store_identity_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","verifier_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#).unwrap();
        if !composite {
            doc.schema_version = 3;
            doc.profile = lab_core::activation::STAGED_TINY_PROFILE.into();
            doc.capabilities.truncate(1);
        }
        let targets = doc
            .capabilities
            .iter()
            .enumerate()
            .map(|(i, cap)| crate::activation::TargetEnrollment {
                capability_id: cap.id().into(),
                adapter_config: crate::activation::FilePin {
                    path: format!("/generated/sender-{i}.json").into(),
                    sha256: "d".repeat(64),
                },
                work_root: crate::activation::DirectoryIdentity {
                    path: format!("/generated/work-{i}").into(),
                    device: 1,
                    inode: 10 + i as u64,
                },
            })
            .collect::<Vec<_>>();
        for (cap, target) in doc.capabilities.iter_mut().zip(&targets) {
            let hash = crate::activation::target_sha256(target).unwrap();
            match cap {
                lab_core::activation::Capability::CatechismCalibration { target_enrollment_sha256, .. } |
                lab_core::activation::Capability::Olmo { target_enrollment_sha256, .. } |
                lab_core::activation::Capability::Tiny {
                    target_enrollment_sha256,
                    ..
                }
                | lab_core::activation::Capability::Provider {
                    target_enrollment_sha256,
                    ..
                } => *target_enrollment_sha256 = hash,
            }
        }
        let enrollment = crate::activation::Enrollment {
            schema_version: 1,
            profile: "linux_operational_enrollment_v1".into(),
            handoff_id: doc.handoff_id.clone(),
            source_records_sha256: doc.obligation_mapping_sha256.clone(),
            targets,
        };
        doc.enrollment_sha256 = sagrada_lab::sha256(&record(&enrollment).unwrap());
        (doc, enrollment)
    }
    #[test]
    fn planning_selects_validated_schema3_and_composite_members_by_id() {
        for composite in [false, true] {
            let (mut doc, mut enrollment) = planning_fixture(composite);
            doc.capabilities.reverse();
            enrollment.targets.reverse();
            doc.enrollment_sha256 = sagrada_lab::sha256(&record(&enrollment).unwrap());
            let (cap, target) = planning_paired_target(&doc, &enrollment).unwrap();
            assert!(matches!(cap, lab_core::activation::Capability::Tiny { .. }));
            assert_eq!(cap.id(), target.capability_id);
        }
    }
    #[test]
    fn planning_rejects_missing_duplicate_unknown_cross_target_and_wrong_profile() {
        for fault in [
            "missing",
            "duplicate",
            "unknown",
            "cross",
            "profile",
            "source",
            "capability",
        ] {
            let (mut doc, mut enrollment) = planning_fixture(true);
            match fault {
                "missing" => {
                    enrollment.targets.pop();
                }
                "duplicate" => {
                    enrollment.targets[1] = enrollment.targets[0].clone();
                }
                "unknown" => {
                    enrollment.targets[1].capability_id = "not-selected".into();
                }
                "cross" => {
                    enrollment.targets[0].adapter_config =
                        enrollment.targets[1].adapter_config.clone();
                    enrollment.targets[0].work_root = enrollment.targets[1].work_root.clone();
                }
                "profile" => {
                    doc.schema_version = 3;
                }
                "source" => {
                    enrollment.source_records_sha256 = "e".repeat(64);
                }
                "capability" => {
                    doc.capabilities[1] = doc.capabilities[0].clone();
                }
                _ => unreachable!(),
            }
            // Even a matching whole-document digest cannot erase per-ID joins.
            doc.enrollment_sha256 = sagrada_lab::sha256(&record(&enrollment).unwrap());
            assert!(
                planning_paired_target(&doc, &enrollment).is_err(),
                "{fault}"
            );
        }
    }
    #[test]
    fn planning_refusal_does_not_publish_or_advance_store() {
        let t = tempfile::tempdir().unwrap();
        let mut s = Store::create(&t.path().join("db"), "planning-negative").unwrap();
        let before = s.info().unwrap();
        let count = || {
            std::fs::read_dir(t.path().join("db.legacy-private"))
                .unwrap()
                .count()
        };
        let initial = count();
        assert!(s
            .stage_staged_resource_package_plan(&before, b"{}", b"{}", b"{}", b"{}", b"{}", b"{}")
            .is_err());
        assert_eq!(s.info().unwrap(), before);
        assert_eq!(count(), initial);
        s.execute(&lab_core::Envelope {
            schema_version: 2,
            command_id: "pause".into(),
            expected_head: None,
            preconditions: std::collections::BTreeMap::from([("lab:control".into(), 0)]),
            command_type: "lab.pause".into(),
            payload: json!({"paused":true}),
        })
        .unwrap();
        let tip = s.info().unwrap();
        assert!(s
            .stage_staged_resource_package_plan(&before, b"{}", b"{}", b"{}", b"{}", b"{}", b"{}")
            .is_err());
        assert!(s
            .stage_staged_resource_package_plan(&tip, b"{}", b"{}", b"{}", b"{}", b"{}", b"{}")
            .is_err());
        assert_eq!(s.info().unwrap(), tip);
        assert_eq!(count(), initial);
        s.verify().unwrap();
    }
}
impl Store {
    /// Retain a shape/current-binding checked policy declaration, not enrollment.
    /// Only execute_staged_existing_host_enrollment can admit owned fresh evidence.
    pub fn stage_staged_policy_plan(
        &mut self,
        expected: &StoreInfo,
        command: &Envelope,
        policy_bytes: &[u8],
        configuration_bytes: &[u8],
    ) -> Result<Value, LabError> {
        need(
            policy_bytes.len() <= 131072 && configuration_bytes.len() <= 131072,
            "staged policy preparation exceeds bounds",
        )?;
        let before = self.info()?;
        let pause = self
            .entity("lab:control")?
            .ok_or_else(|| invalid("staged policy preparation requires pause"))?;
        need(
            &before == expected && pause.data == json!({"paused":true}),
            "staged policy preparation tip or pause differs",
        )?;
        lab_core::validate_envelope(command)?;
        need(
            command.command_type == core::staged::ENROLL_COMMAND
                && command
                    .expected_head
                    .as_ref()
                    .is_none_or(|h| h == &before.head),
            "staged policy preparation command differs",
        )?;
        let request = core::staged::runtime::request(command)?;
        let policy: core::staged::PolicyEnvelopeV5 = parse(policy_bytes)?;
        policy.validate_shape()?;
        need(
            record(&policy)? == policy_bytes
                && sagrada_lab::sha256(policy_bytes) == request.policy_sha256,
            "staged policy preparation identity differs",
        )?;
        let bindings = core::staged::runtime::capture(command, &SqlReader(&self.connection))?;
        crate::exposure::verify_source(&bindings.source, &self.private_archives)?;
        let source = lab_core::exposure::source_inventory(&bindings.source)?;
        let (_, activation) = lab_core::activation::current(&SqlReader(&self.connection))?
            .ok_or_else(|| invalid("staged policy requires current activation"))?;
        let config: CollectorConfigurationV3 = parse(configuration_bytes)?;
        let d = &policy.window_policy;
        need(
            bindings.policy_current.is_none()
                && d.source_inventory_sha256 == lab_core::exposure::digest(&source)?
                && d.handoff_id == activation.document.handoff_id
                && d.budget_id == activation.document.budget_id
                && d.activation_id == activation.activation_id
                && d.activation_current_version == bindings.activation_current.version
                && activation
                    .document
                    .capabilities
                    .iter()
                    .any(|cap| d.within_capability(cap))
                && d.storage_v2.as_ref() == Some(&config.storage_binding()?)
                && d.handoff_id == config.legacy.handoff_id
                && d.activation_id == config.legacy.activation_id
                && d.target_enrollment_sha256 == config.legacy.target_enrollment_sha256
                && d.collector_release_sha256 == config.legacy.collector_release_sha256
                && d.standing_authority_sha256 == config.legacy.standing_authority_sha256,
            "staged policy preparation current bindings differ",
        )?;
        let package_raw = self
            .private_archives
            .read(&d.resource_evidence_sha256)
            .map_err(storage)?;
        let package = lab_core::decode_record_json(&package_raw)?;
        let worker: core::staged::InstalledWorkerContractV1 =
            serde_json::from_value(package["worker"].clone()).map_err(storage)?;
        need(
            package["schema_version"] == 1
                && package["profile"] == "staged_supervised_resource_package_v1"
                && package["generation"] == before.generation
                && package["window"]
                    == serde_json::to_value(&d.operating_window).map_err(storage)?
                && worker.sender_configuration_sha256 == d.sender_config_sha256
                && worker.maximum_scratch_bytes == d.scratch_limit_bytes,
            "staged policy preparation package differs",
        )?;
        let reference = self.private_archives.put(policy_bytes).map_err(storage)?;
        need(
            self.info()? == before && self.entity("lab:control")? == Some(pause),
            "staged policy preparation changed Store; reconcile retained declaration",
        )?;
        Ok(
            json!({"schema_version":1,"profile":"staged_policy_preparation_v1","store":before,"policy_reference":reference,"canonical_transition":false,"enrolled":false,"fresh_custody":false,"execution_authority":false,"financial_authority":false}),
        )
    }
}
