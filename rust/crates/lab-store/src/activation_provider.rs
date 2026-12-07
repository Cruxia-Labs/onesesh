//! Live sender target acquisition. The Kimi observation has no activation or spending authority.
use super::*;
use crate::provider_release;

pub(super) fn selected(doc: &core::ActivationDocument) -> bool {
    matches!(
        doc.capabilities.as_slice(),
        [core::Capability::Provider { .. }]
    )
}

pub(super) fn selected_for(doc: &core::ActivationDocument, id: &str) -> bool {
    (selected(doc) || composite_targets(doc))
        && doc
            .capabilities
            .iter()
            .any(|c| c.id() == id && matches!(c, core::Capability::Provider { .. }))
}
fn capability_for<'a>(
    doc: &'a core::ActivationDocument,
    id: &str,
) -> Result<&'a core::Capability, LabError> {
    need(
        selected_for(doc, id),
        "selected provider capability differs",
    )?;
    doc.capabilities
        .iter()
        .find(|c| c.id() == id)
        .ok_or_else(|| invalid("selected provider capability absent"))
}

fn check(
    capability: &core::Capability,
    loaded: &provider_release::LoadedRelease,
) -> Result<(), LabError> {
    check_config(capability, loaded.config())
}
fn check_config(
    capability: &core::Capability,
    config: &provider_release::Config,
) -> Result<(), LabError> {
    let core::Capability::Provider {
        route,
        model,
        continuation_format,
        adapter_release_sha256,
        account_reference,
        maximum_request_bytes,
        maximum_output_tokens,
        ..
    } = capability
    else {
        return Err(invalid("direct Fable provider target required"));
    };
    need(
        route == "anthropic_direct"
            && model == "claude-fable-5-1"
            && continuation_format == "anthropic_messages_v1"
            && config.schema_version == 2
            && config.release.schema_version == 2
            && config.release.transport_profile == lab_core::provider::LIVE_TRANSPORT_PROFILE
            && config.fixture_file.is_none()
            && config.release.fixture_sha256.is_none()
            && config.credentials.len() == 1
            && config.release.account_references.len() == 1
            && config
                .credentials
                .get(route)
                .is_some_and(|v| &v.account_reference == account_reference)
            && config.release.account_references.get(route) == Some(account_reference)
            && &config.release.release_sha256 == adapter_release_sha256
            && *maximum_request_bytes <= 4 * 1024 * 1024
            && *maximum_output_tokens <= 65536,
        "direct Fable target route, source, account or bounds differ",
    )
}

fn kimi_target_config(
    capability: &core::Capability,
    cfg: &provider_release::Config,
) -> Result<(), LabError> {
    let core::Capability::Provider {
        route,
        model,
        continuation_format,
        account_reference,
        adapter_release_sha256,
        ..
    } = capability
    else {
        return Err(invalid("Kimi provider capability required"));
    };
    need(
        cfg.schema_version == 3
            && cfg.release.is_kimi_session()
            && cfg.release.transport_profile == lab_core::provider::LIVE_TRANSPORT_PROFILE
            && cfg.fixture_file.is_none()
            && cfg.release.fixture_sha256.is_none()
            && route == "openrouter_inferencenet"
            && model == "moonshotai/kimi-k3"
            && continuation_format == "openai_chat_v1"
            && &cfg.release.release_sha256 == adapter_release_sha256
            && cfg.release.account_references.len() == 1
            && cfg.release.account_references.get(route) == Some(account_reference)
            && cfg.credentials.len() == 1
            && cfg
                .credentials
                .get(route)
                .is_some_and(|source| &source.account_reference == account_reference),
        "capped Kimi target release, account or route differs",
    )
}

fn kimi_protected_paths() -> Vec<PathBuf> {
    vec![
        crate::kimi_issuer::ISSUER.into(),
        crate::kimi_issuer::ROOT.into(),
        crate::kimi_issuer::LIFETIME_REVIEW.into(),
    ]
}

/// Source/namespace custody plus the fixed installed policy's current private
/// credential comparison. No network, publication or activation occurs here.
pub(super) fn acquire(
    v: &FixedOperationalVerifier,
    doc: &core::ActivationDocument,
    enrollment: &Enrollment,
    id: &str,
    full_custody: bool,
) -> Result<Selected, LabError> {
    core::validate_document(doc)?;
    validate_targets(doc, enrollment)?;
    let capability = capability_for(doc, id)?;
    need(
        doc.provenance_profile == LINUX
            && selected_for(doc, id)
            && enrollment.schema_version == 1
            && enrollment.profile == "linux_operational_enrollment_v1"
            && enrollment.handoff_id == doc.handoff_id
            && enrollment.source_records_sha256 == doc.obligation_mapping_sha256,
        "production provider enrollment differs",
    )?;
    let controls = if full_custody {
        controls(v)?
    } else {
        let mut c = v.controls()?;
        let pin = v
            .config
            .target_layout
            .as_ref()
            .ok_or_else(|| invalid("target layout missing"))?;
        c.insert("target_layout".into(), pinned(pin, MAX_CONTROL)?);
        c
    };
    let (target, adapter) = v.target(doc, enrollment, id)?;
    let loaded = provider_release::LoadedRelease::load(&target.adapter_config.path)?;
    let kimi = core::is_kimi_session_composite(doc);
    if kimi {
        kimi_target_config(capability, loaded.config())?;
    } else {
        check(capability, &loaded)?;
    }
    need(
        loaded.config_bytes() == adapter
            && loaded.config_sha256() == target.adapter_config.sha256
            && Path::new(&loaded.config().work_root) == target.work_root.path,
        "provider sender configuration or workspace differs",
    )?;
    let cfg = loaded.config();
    let mut exclusions = vec![
        PathBuf::from(&cfg.source_root),
        PathBuf::from(&cfg.release.executable),
    ];
    // Protect credential paths before the installed-policy loader privately
    // compares the selected credential with the authenticated acquisition.
    exclusions.extend(
        cfg.credentials
            .values()
            .map(|v| PathBuf::from(&v.credential_file)),
    );
    exclusions.extend(if kimi {
        kimi_protected_paths()
    } else if core::is_composite(doc) {
        vec![
            crate::fable_policy::ISSUER_PATH.into(),
            crate::fable_policy::ISSUER_ROOT.into(),
            crate::fable_policy::SESSIONS_ROOT.into(),
        ]
    } else {
        vec![
            crate::fable_policy::POLICY_PATH.into(),
            crate::fable_policy::ROOT.into(),
        ]
    });
    let protected = target_paths(
        &controls,
        &target,
        &exclusions,
        &v.config,
        &v.config_pin.path,
    )?;
    let layout: targets::Layout = parse(&controls["target_layout"])?;
    let mounts = mount_bytes()?;
    let qualify = if composite_targets(doc) {
        targets::qualify_provider_workspace
    } else {
        targets::qualify
    };
    qualify(
        &layout,
        &observed_alias(&layout)?,
        &target,
        &directory(&target.work_root.path)?,
        &protected,
        &mounts,
    )?;
    need(
        pinned(&target.adapter_config, MAX_CONTROL)? == adapter
            && directory(&target.work_root.path)? == target.work_root
            && mount_bytes()? == mounts,
        "provider target changed during acquisition",
    )?;
    // Custody of a v3 sender never mints a Fable or a Kimi spending permit.
    let (policy, issuer) = if kimi {
        (None, None)
    } else if core::is_composite(doc) {
        (
            None,
            Some(crate::fable_policy::InstalledIssuer::load(
                doc, capability, &loaded,
            )?),
        )
    } else {
        let policy = crate::fable_policy::InstalledPolicy::load(capability, &loaded)?;
        policy.matches_activation(doc)?;
        (Some(policy), None)
    };
    Ok(Selected {
        loaded: if kimi {
            LoadedTarget::Kimi(loaded)
        } else {
            LoadedTarget::Fable(loaded)
        },
        policy,
        issuer,
        controls,
        adapter,
        protected,
        mounts,
    })
}

pub(super) fn replay(
    doc: &core::ActivationDocument,
    target: &TargetEnrollment,
    raw: &[u8],
    archives: &ArchiveStore,
    refs: &BTreeMap<String, core::PrivateRef>,
) -> Result<Vec<PathBuf>, LabError> {
    let cfg = provider_release::config_document(raw)?;
    let capability = capability_for(doc, &target.capability_id)?;
    let kimi = core::is_kimi_session_composite(doc);
    if kimi {
        kimi_target_config(capability, &cfg)?;
    } else {
        check_config(capability, &cfg)?;
    }
    let prefix = if kimi { "kimi" } else { "fable" };
    need(
        Path::new(&cfg.work_root) == target.work_root.path,
        "retained provider workspace differs",
    )?;
    need(
        hash(&retained(archives, refs, &format!("{prefix}_interpreter"))?)
            == cfg.release.interpreter_sha256,
        "retained provider interpreter differs",
    )?;
    for name in cfg.release.source_sha256.keys() {
        need(
            hash(&retained(
                archives,
                refs,
                &format!("{prefix}_source:{name}"),
            )?) == cfg.release.source_sha256[name],
            "retained provider source differs",
        )?;
    }
    let mut paths = vec![
        cfg.source_root.clone().into(),
        cfg.release.executable.clone().into(),
    ];
    if kimi {
        paths.extend(kimi_protected_paths());
    } else if core::is_composite(doc) {
        crate::fable_policy::verify_issuer_activation_original(
            &retained(archives, refs, "fable_issuer_original")?,
            doc,
            capability,
            raw,
        )?;
        paths.extend([
            crate::fable_policy::ISSUER_PATH.into(),
            crate::fable_policy::ISSUER_ROOT.into(),
            crate::fable_policy::SESSIONS_ROOT.into(),
        ]);
    } else {
        crate::fable_policy::verify_activation_original(
            &retained(archives, refs, "fable_policy_original")?,
            doc,
            capability,
            raw,
        )?;
        paths.extend([
            crate::fable_policy::POLICY_PATH.into(),
            crate::fable_policy::ROOT.into(),
        ]);
    }
    paths.extend(
        cfg.credentials
            .values()
            .map(|v| PathBuf::from(&v.credential_file)),
    );
    Ok(paths)
}

/// Bind a loaded six-source sender to the selected paid session and its initial request.
/// Current owner state, issuer terms and outstanding reservations remain admission checks.
fn kimi_binding(
    capability: &core::Capability,
    loaded: &provider_release::LoadedRelease,
    instrument: &lab_core::provider::ProviderInstrument,
    paid: &lab_core::reserved_paid::EnrollmentDocument,
    initial_request: &[u8],
) -> Result<(), LabError> {
    use lab_core::reserved_paid::{self, Selection};
    reserved_paid::validate_document(paid)?;
    let Selection::KimiSessionProviderV1 {
        capability_id,
        target_enrollment_sha256,
        adapter_release_sha256,
        maximum_output_tokens,
        issuer_sha256,
        initial_request_sha256,
        ..
    } = &paid.selection
    else {
        return Err(invalid("Kimi target requires a named capped Kimi session"));
    };
    let core::Capability::Provider {
        capability_id: id,
        target_enrollment_sha256: target,
        adapter_release_sha256: release,
        cost_bound_policy_sha256: issuer,
        route,
        model,
        continuation_format,
        account_reference,
        maximum_request_bytes,
        maximum_output_tokens: tokens,
        maximum_timeout_seconds,
        minimum_reservation_nano_usd,
        maximum_reservation_nano_usd,
    } = capability
    else {
        return Err(invalid("Kimi provider capability required"));
    };
    let cfg = loaded.config();
    kimi_target_config(capability, cfg)?;
    instrument.validate()?;
    let requested_tokens =
        crate::provider::kimi_session_opening_terms(initial_request, paid.maximum_reservation_nano_usd)?;
    need(
        cfg.release.accepts_instrument(instrument)
            && instrument.model == *model
            && instrument.continuation_format == *continuation_format
            && instrument.route == *route
            && instrument.account_reference.as_ref() == Some(account_reference)
            && account_reference == &paid.account_reference
            && capability_id == id
            && target_enrollment_sha256 == target
            && adapter_release_sha256 == release
            && &cfg.release.release_sha256 == release
            && loaded.config_sha256() == paid.sender_config_sha256
            && issuer_sha256 == issuer
            && maximum_output_tokens == tokens
            && requested_tokens <= *tokens
            && instrument.timeout_seconds <= paid.maximum_timeout_seconds
            && paid.maximum_timeout_seconds <= *maximum_timeout_seconds
            && initial_request.len() as u64 <= paid.maximum_request_bytes
            && paid.maximum_request_bytes <= *maximum_request_bytes
            && (*minimum_reservation_nano_usd..=*maximum_reservation_nano_usd)
                .contains(&paid.maximum_reservation_nano_usd)
            && &hash(initial_request) == initial_request_sha256,
        "Kimi sender, session selection, initial request or activation bounds differ",
    )
}

impl FixedOperationalVerifier {
    /// Observe the configured production host target against a prospective Kimi enrollment.
    /// No credential bytes, request bytes, start guard or reusable authority token are returned.
    pub fn observe_kimi_session_target(
        &self,
        store: &crate::Store,
        instrument: &lab_core::provider::ProviderInstrument,
        paid: &lab_core::reserved_paid::EnrollmentDocument,
    ) -> Result<Value, LabError> {
        self.inspect_kimi_session_target(store, instrument, paid)
            .map(|(observation, _)| observation)
    }

    /// Read the fixed issuer's account-capacity evidence for this exact target.
    /// The result does not qualify a financial bound or authorize a send.
    pub fn observe_kimi_session_cost(
        &self,
        store: &crate::Store,
        instrument: &lab_core::provider::ProviderInstrument,
        paid: &lab_core::reserved_paid::EnrollmentDocument,
    ) -> Result<Value, LabError> {
        let (target, sender) = self.inspect_kimi_session_target(store, instrument, paid)?;
        let capacity = crate::kimi_issuer::observe_capacity(paid, &sender)?;
        need(
            target["observation_head"] == store.info()?.head,
            "Kimi authority changed during cost observation",
        )?;
        Ok(
            json!({"schema_version":1, "profile":"kimi_target_capacity_observation_v1",
            "target":target, "capacity":capacity, "issuer_qualified":false, "dispatch_authorized":false}),
        )
    }

    fn inspect_kimi_session_target(
        &self,
        store: &crate::Store,
        instrument: &lab_core::provider::ProviderInstrument,
        paid: &lab_core::reserved_paid::EnrollmentDocument,
    ) -> Result<(Value, provider_release::LoadedRelease), LabError> {
        let before = store.info()?;
        let controls = controls(self)?;
        let doc: core::ActivationDocument = parse(&controls["document"])?;
        let enrollment: Enrollment = parse(&controls["enrollment"])?;
        core::validate_document(&doc)?;
        need(
            self.config.profile == LINUX_CHECKER
                && core::is_kimi_session_composite(&doc)
                && before.generation == paid.generation
                && doc.provenance_profile == LINUX
                && enrollment.schema_version == 1
                && enrollment.profile == "linux_operational_enrollment_v1"
                && enrollment.handoff_id == doc.handoff_id
                && paid.handoff_id == doc.handoff_id
                && paid.generation == doc.target_generation
                && paid.budget_id == doc.budget_id
                && paid.activation_id == core::document_id(&doc)?
                && hash(&controls["enrollment"]) == doc.enrollment_sha256
                && enrollment.source_records_sha256 == doc.obligation_mapping_sha256,
            "production Kimi activation, enrollment or handoff differs",
        )?;
        validate_targets(&doc, &enrollment)?;
        let lab_core::reserved_paid::Selection::KimiSessionProviderV1 {
            capability_id,
            investigator_id,
            context_id,
            initial_request_sha256,
            maximum_turns,
            ..
        } = &paid.selection
        else {
            return Err(invalid("named Kimi session required"));
        };
        let reader = crate::SqlReader(&store.connection);
        let (_, session) = lab_core::investigator::session(&reader, investigator_id)?;
        let (entity, context) = lab_core::investigator::retained_context(&reader, context_id)?;
        need(
            session.context_id == *context_id
                && session.context_version == entity.version
                && session.investigation_id == context.policy.investigation_id
                && session.investigation_id == context.bindings.investigation_id
                && session.human_session_id == context.bindings.human_session_id
                && session.route == context.policy.route
                && session.route == "openrouter_inferencenet"
                && session.model == instrument.model
                && session.continuation_format == instrument.continuation_format
                && session.allowance <= *maximum_turns
                && session.consumed_responses == 0
                && session.request_turn_index == 0
                && session.pending_request.is_none()
                && session.prepared_turn_id.is_none()
                && session.response_state.is_none()
                && context.policy.request_profile.is_some_and(|p| p.is_kimi_session())
                && session.request_sha256 == context.request_sha256
                && &session.request_sha256 == initial_request_sha256
                && session.request_bytes == context.request_bytes
                && session.context_manifest_sha256 == context.manifest_sha256
                && session.context_manifest_bytes == context.manifest_bytes,
            "cold Kimi owner or currently permitted context differs",
        )?;
        let initial_request = store
            .artifacts
            .read(initial_request_sha256)
            .map_err(storage)?;
        need(
            initial_request.len() as u64 == session.request_bytes,
            "Kimi owned request size differs",
        )?;
        let capability = doc
            .capabilities
            .iter()
            .find(|cap| cap.id() == capability_id)
            .ok_or_else(|| invalid("Kimi target capability missing"))?;
        let (target, adapter) = self.target(&doc, &enrollment, capability_id)?;
        let loaded = provider_release::LoadedRelease::load(&target.adapter_config.path)?;
        crate::provider::owned_kimi_session_terms(&initial_request, paid.maximum_reservation_nano_usd, context.policy.request_profile)?;
        kimi_binding(capability, &loaded, instrument, paid, &initial_request)?;
        let cfg = loaded.config();
        need(
            loaded.config_bytes() == adapter
                && loaded.config_sha256() == target.adapter_config.sha256
                && Path::new(&cfg.work_root) == target.work_root.path,
            "installed Kimi target differs",
        )?;
        let peer = enrollment
            .targets
            .iter()
            .find(|other| other.capability_id != *capability_id)
            .ok_or_else(|| invalid("paired Tiny target is absent"))?;
        need(
            directory(&peer.work_root.path)? == peer.work_root,
            "paired Tiny workspace identity changed",
        )?;
        let exclusions = [
            peer.work_root.path.clone(),
            peer.adapter_config.path.clone(),
            PathBuf::from(&cfg.source_root),
            PathBuf::from(&cfg.release.executable),
            PathBuf::from(&cfg.credentials["openrouter_inferencenet"].credential_file),
        ];
        let protected = target_paths(
            &controls,
            &target,
            &exclusions,
            &self.config,
            &self.config_pin.path,
        )?;
        let layout: targets::Layout = parse(&controls["target_layout"])?;
        let mounts = mount_bytes()?;
        targets::qualify_provider_workspace(
            &layout,
            &observed_alias(&layout)?,
            &target,
            &directory(&target.work_root.path)?,
            &protected,
            &mounts,
        )?;
        need(
            pinned(&target.adapter_config, MAX_CONTROL)? == adapter
                && directory(&target.work_root.path)? == target.work_root
                && mount_bytes()? == mounts
                && directory(&peer.work_root.path)? == peer.work_root
                && store.info()? == before,
            "Kimi target or authority head changed during acquisition",
        )?;
        Ok((
            json!({"schema_version":1, "profile":"kimi_session_target_observation_v1",
            "investigator_id":investigator_id, "context_id":context_id, "initial_request_sha256":initial_request_sha256,
            "paid_document_sha256":lab_core::reserved_paid::digest(paid)?, "observation_head":before.head,
            "adapter_release_sha256":cfg.release.release_sha256, "sender_config_sha256":loaded.config_sha256(),
            "target_enrollment_sha256":capability.target(), "source_count":loaded.sources().len(),
            "issuer_qualified":false, "dispatch_authorized":false}),
            loaded,
        ))
    }

    pub(crate) fn provider_start_guard(
        &self,
        data: &core::ActivationData,
        bound: &core::AdmittedEffect,
        raw: &[u8],
        owned: Option<&crate::fable_policy::OwnedRequest>,
    ) -> Result<crate::provider::PaidStartGuard, LabError> {
        let controls = self.controls()?;
        let doc: core::ActivationDocument = parse(&controls["document"])?;
        need(doc == data.document, "Fable current activation differs")?;
        let enrollment: Enrollment = parse(&controls["enrollment"])?;
        let target = acquire(
            self,
            &doc,
            &enrollment,
            &bound.activation.capability_id,
            false,
        )?;
        if core::is_kimi_session_composite(&doc) {
            let d = owned
                .ok_or_else(|| invalid("Kimi investigator request missing"))?
                .kimi_session(raw, &bound.effect)?;
            let LoadedTarget::Kimi(loaded) = target.loaded else {
                return Err(invalid("Kimi sender missing"));
            };
            let core::Effect::Provider { instrument, .. } = &bound.effect.effect else {
                return Err(invalid("Kimi provider effect required"));
            };
            let lab_core::reserved_paid::Selection::KimiSessionProviderV1 {
                capability_id,
                target_enrollment_sha256,
                adapter_release_sha256,
                issuer_sha256,
                ..
            } = &d.selection
            else {
                return Err(invalid("Kimi enrollment selection required"));
            };
            let cap = capability_for(&doc, capability_id)?;
            let core::Capability::Provider {
                cost_bound_policy_sha256,
                ..
            } = cap
            else {
                return Err(invalid("Kimi capability missing"));
            };
            need(
                d.activation_id == core::document_id(&doc)?
                    && d.generation == doc.target_generation
                    && d.budget_id == doc.budget_id
                    && d.handoff_id == doc.handoff_id
                    && &bound.activation.capability_id == capability_id
                    && cap.target() == target_enrollment_sha256
                    && cost_bound_policy_sha256 == issuer_sha256
                    && &loaded.config().release.release_sha256 == adapter_release_sha256
                    && loaded.config().release.accepts_instrument(instrument)
                    && instrument.account_reference.as_ref() == Some(&d.account_reference)
                    && bound.effect.reservation_nano_usd == d.maximum_reservation_nano_usd
                    && loaded.config_sha256() == d.sender_config_sha256,
                "Kimi current issuer, reservation, sender or activation differs",
            )?;
            let custody = crate::kimi_issuer::start_guard(d, &loaded, raw)?;
            return Ok(crate::provider::PaidStartGuard::Kimi {
                custody,
                enrollment_sha256: lab_core::reserved_paid::digest(d)?,
                request_sha256: bound.effect.request_sha256.clone(),
            });
        }
        let guard = if let Some(issuer) = target.issuer {
            crate::fable_policy::start_owned_session(issuer, raw, &bound.effect, owned)
        } else {
            target
                .policy
                .ok_or_else(|| invalid("Fable installed policy missing"))?
                .start(raw, &bound.effect, owned)
        }?;
        Ok(crate::provider::PaidStartGuard::Fable(guard))
    }
}

#[cfg(test)]
#[path = "activation_provider_tests.rs"]
mod tests;
