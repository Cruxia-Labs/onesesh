//! Operational permission is a separate, revocable record over an immutable
//! imported opening. Typed evidence comes from the fixed Store verifier; this
//! reducer does not authenticate a host or infer a financial bound from JSON.
use super::*;
use crate::execution::{ResourceClass, ScopeEntry};
use lab_accounting::Money;

pub const OLMO_PROFILE: &str = "supervised_olmo_three_update_v7";
pub const CALIBRATION_PROFILE: &str = "supervised_catechism_qwen25_7b_cpu_v8";
pub const CALIBRATION_CAPABILITY: &str = "catechism-qwen25-7b-calibration";
pub const CALIBRATION_RESERVATION_NANO_USD: i64 = 2_290_000_000;
pub const PROFILE: &str = "legacy_operational_activation_v1";
pub const POLICY_COMPOSITE_PROFILE: &str = "supervised_policy_composite_v5";
pub const KIMI_SESSION_COMPOSITE_PROFILE: &str = "supervised_policy_kimi_session_v6";
pub const POLICY_TRAIN: &str = "baf678388f644aca6e727d09db98d6c89493fe1f88c7c1552ca7c45de7cce650";
pub const POLICY_DRAW: &str = "9d7313d43c331b1fde37bbbcfa462f8c7d1725e1f674d7708971af8458119734";
pub const COMPOSITE_PROFILE: &str = "legacy_operational_activation_staged_composite_v4";
pub const STAGED_TINY_PROFILE: &str = "legacy_operational_activation_staged_tiny_v3";
pub const PAIRED_TINY_PROFILE: &str = "legacy_operational_activation_paired_tiny_v2";
pub const MIXED_TRAIN: &str = "37d3f8e390367845fb6fc072ef0f3f164a466d1a4e4164ce37dd589883fc3dbb";
pub const MIXED_DRAW: &str = crate::development_draw::RELEASE;

pub(crate) fn present_digest<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// A legacy release implements its whole original operation set. A reviewed
/// pair selects one release per operation under the same capability and budget.
pub(crate) fn release_for_operation<'a>(
    training: &'a str, evaluation: Option<&'a str>, operation: &str,
) -> Option<&'a str> {
    match operation {
        "initialize" | "train" | "fork" => Some(training),
        "evaluate" => Some(evaluation.unwrap_or(training)),
        _ => None,
    }
}

pub const OBSERVER: &str = "retained_legacy_receipts_v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Capability {
    CatechismCalibration {
        capability_id: String,
        target_enrollment_sha256: String,
        scope_id: String,
        execution_id: String,
        attempt_id: String,
        worker_id: String,
        specification_sha256: String,
        instrument_sha256: String,
        request_sha256: String,
    },
    Olmo {
        capability_id: String,
        target_enrollment_sha256: String,
        campaign: crate::olmo::Campaign,
    },
    Provider {
        capability_id: String,
        route: String,
        model: String,
        continuation_format: String,
        adapter_release_sha256: String,
        account_reference: String,
        target_enrollment_sha256: String,
        cost_bound_policy_sha256: String,
        maximum_timeout_seconds: u32,
        maximum_request_bytes: u64,
        maximum_output_tokens: u32,
        minimum_reservation_nano_usd: Money,
        maximum_reservation_nano_usd: Money,
    },
    Tiny {
        capability_id: String,
        adapter_release_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present_digest")]
        evaluation_release_sha256: Option<String>,
        target_enrollment_sha256: String,
        maximum_timeout_seconds: u32,
        maximum_input_bytes: u64,
        maximum_output_bytes: u64,
        maximum_reservation_nano_usd: Money,
    },
}
impl Capability {
    pub fn id(&self) -> &str {
        match self {
            Self::CatechismCalibration { capability_id, .. } | Self::Olmo { capability_id, .. } | Self::Provider { capability_id, .. } | Self::Tiny { capability_id, .. } => {
                capability_id
            }
        }
    }
    pub fn target(&self) -> &str {
        match self {
            Self::CatechismCalibration { target_enrollment_sha256, .. } | Self::Olmo { target_enrollment_sha256, .. } | Self::Provider {
                target_enrollment_sha256,
                ..
            }
            | Self::Tiny {
                target_enrollment_sha256,
                ..
            } => target_enrollment_sha256,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActivationDocument {
    pub schema_version: u32,
    pub profile: String,
    pub provenance_profile: String,
    pub handoff_id: String,
    pub source_authority_sha256: String,
    pub target_generation: String,
    pub target_store_identity_sha256: String,
    pub target_release_sha256: String,
    pub budget_id: String,
    pub retirement_plan_sha256: String,
    pub retirement_receipt_sha256: String,
    pub retirement_completion_sha256: String,
    pub capture_manifest_sha256: String,
    pub custody_index_sha256: String,
    pub obligation_mapping_sha256: String,
    pub enrollment_sha256: String,
    pub verifier_sha256: String,
    pub capabilities: Vec<Capability>,
}

/// Derived from exact retained producer/terminal evidence and current fixed
/// source/target checks, not an HTTP-authored attestation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FenceBinding {
    pub retirement_plan_sha256: String,
    pub source_fence_fingerprint_sha256: String,
    pub boot_id: String,
    pub target_generation: String,
    pub target_release_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActivationData {
    pub activation_id: String,
    pub document: ActivationDocument,
    pub fence: FenceBinding,
    pub origin_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CurrentData {
    pub handoff_id: String,
    pub activation_id: String,
    pub active: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActiveBinding {
    pub handoff_id: String,
    pub activation_id: String,
    pub current_version: u64,
    pub capability_id: String,
    pub target_enrollment_sha256: String,
    pub source_fence_fingerprint_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Effect {
    CatechismCalibration { request_bytes: u64 },
    Olmo { role: crate::olmo::Role, request_bytes: u64 },
    AdminRegistry { instrument: crate::admin_registry::Instrument, request_bytes: u64 },
    Provisioning {
        instrument: crate::reserved_paid::Instrument,
        request_bytes: u64,
    },
    SandboxTiny {
        instrument: crate::tiny::TinyInstrument,
        transport: crate::remote::Instrument,
        operation: String,
        request_bytes: u64,
    },
    Provider {
        instrument: crate::provider::ProviderInstrument,
        request_bytes: u64,
        maximum_output_tokens: u32,
    },
    Tiny {
        instrument: crate::tiny::TinyInstrument,
        operation: String,
        request_bytes: u64,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EffectBinding {
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub resource_class: ResourceClass,
    pub reservation_nano_usd: Money,
    pub effect: Effect,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum PolicySelection {
    Publication(crate::admin_registry_policy::Selection),
    Import(crate::olmo_import_policy::Selection),
}
fn selected_policy<'de, D: Deserializer<'de>>(input: D) -> Result<Option<PolicySelection>, D::Error> {
    PolicySelection::deserialize(input).map(Some)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdmittedEffect {
    pub effect: EffectBinding,
    pub activation: ActiveBinding,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="selected_policy")]
    pub policy_selection: Option<PolicySelection>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OperationalScope {
    pub scope_id: String,
    pub entries: BTreeMap<String, AdmittedEffect>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OperationalExecution {
    pub execution_id: String,
    pub admitted: AdmittedEffect,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrivateRef {
    pub sha256: String,
    pub size_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Evidence {
    Activate {
        document: ActivationDocument,
        fence: FenceBinding,
        origin_sha256: String,
        private_objects: Vec<PrivateRef>,
    },
    Revoke {
        reason_sha256: String,
        size_bytes: u64,
        origin_sha256: String,
        private_objects: Vec<PrivateRef>,
    },
    Observe {
        imported: Entity,
        original_attempt_id: String,
        origin_sha256: String,
        private_objects: Vec<PrivateRef>,
    },
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivateRequest {
    pub activation_sha256: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    pub activation_id: String,
    pub reason_sha256: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObserveRequest {
    pub imported_id: String,
    pub source_attempt_id: String,
    pub observation_id: String,
}
pub enum Command {
    Activate(ActivateRequest),
    Revoke(RevokeRequest),
    Observe(ObserveRequest),
}
pub fn is_command(kind: &str) -> bool {
    matches!(
        kind,
        "authority.handoff_activate" | "authority.handoff_revoke" | "imported.observe"
    )
}
pub fn request(e: &Envelope) -> Result<Command, LabError> {
    Ok(match e.command_type.as_str() {
        "authority.handoff_activate" => {
            let p: ActivateRequest = payload(&e.payload)?;
            validate_digest(&p.activation_sha256)?;
            Command::Activate(p)
        }
        "authority.handoff_revoke" => {
            let p: RevokeRequest = payload(&e.payload)?;
            validate_digest(&p.activation_id)?;
            validate_digest(&p.reason_sha256)?;
            Command::Revoke(p)
        }
        "imported.observe" => {
            let p: ObserveRequest = payload(&e.payload)?;
            validate_digest(&p.imported_id)?;
            validate_id(&p.observation_id)?;
            if p.source_attempt_id.is_empty()
                || p.source_attempt_id.len() > 256
                || p.source_attempt_id.contains('\0')
            {
                return Err(invalid("invalid original attempt identity"));
            }
            Command::Observe(p)
        }
        _ => return Err(invalid("unsupported activation command")),
    })
}
pub fn validate(e: &Envelope) -> Result<(), LabError> {
    request(e).map(|_| ())
}
pub fn document_id(d: &ActivationDocument) -> Result<String, LabError> {
    Ok(format!(
        "{:x}",
        Sha256::digest(canonical_record_bytes(&to_value(d)?)?)
    ))
}
/// Both composite profiles use the direct Fable session issuer and disjoint targets.
pub fn is_composite(doc: &ActivationDocument) -> bool {
    matches!((doc.schema_version, doc.profile.as_str()),
        (4, COMPOSITE_PROFILE) | (5, POLICY_COMPOSITE_PROFILE))
}

pub fn is_kimi_session_composite(doc: &ActivationDocument) -> bool {
    (doc.schema_version, doc.profile.as_str()) == (6, KIMI_SESSION_COMPOSITE_PROFILE)
}

pub fn validate_document(d: &ActivationDocument) -> Result<(), LabError> {
    let policy_successor = (d.schema_version, d.profile.as_str()) == (5, POLICY_COMPOSITE_PROFILE);
    let kimi_session = is_kimi_session_composite(d);
    let (training_release, evaluation_release) = if policy_successor || kimi_session {
        (POLICY_TRAIN, POLICY_DRAW)
    } else {
        (MIXED_TRAIN, MIXED_DRAW)
    };
    let paired = match (d.schema_version, d.profile.as_str()) {
        (8, CALIBRATION_PROFILE) => {
            if d.provenance_profile != "fixed_linux_retirement_v1"
                || !matches!(d.capabilities.as_slice(), [Capability::CatechismCalibration { .. }]) {
                return Err(invalid("calibration activation requires exactly one supervised Linux CPU workload"));
            }
            false
        }
        (7, OLMO_PROFILE) => {
            if d.provenance_profile != "fixed_linux_retirement_v1"
                || !matches!(d.capabilities.as_slice(), [Capability::Olmo { .. }]) {
                return Err(invalid("OLMo activation requires one supervised Linux workload"));
            }
            false
        },
        (1, PROFILE) => false,
        (2, PAIRED_TINY_PROFILE) => true,
        (4, COMPOSITE_PROFILE) | (5, POLICY_COMPOSITE_PROFILE) => {
            if d.provenance_profile != "fixed_linux_retirement_v1" || d.capabilities.len()!=2
                || d.capabilities.iter().filter(|c|matches!(c,Capability::Tiny{evaluation_release_sha256:Some(_),..})).count()!=1
                || d.capabilities.iter().filter(|c|matches!(c,Capability::Provider{route,model,continuation_format,..} if route=="anthropic_direct" && model=="claude-fable-5-1" && continuation_format=="anthropic_messages_v1")).count()!=1 {
                return Err(invalid("composite activation requires exactly one direct Fable and one paired Tiny capability"));
            }
            true
        },
        (6, KIMI_SESSION_COMPOSITE_PROFILE) => {
            if d.provenance_profile != "fixed_linux_retirement_v1" || d.capabilities.len() != 2
                || !d.capabilities.iter().any(|c| matches!(c, Capability::Tiny { evaluation_release_sha256: Some(_), .. }))
                || !d.capabilities.iter().any(|c| matches!(c, Capability::Provider { route, model, continuation_format, .. }
                    if route == "openrouter_inferencenet" && model == "moonshotai/kimi-k3" && continuation_format == "openai_chat_v1"))
                || d.capabilities[0].target() == d.capabilities[1].target() {
                return Err(invalid("Kimi session activation requires separate capped Kimi and paired Tiny targets"));
            }
            true
        }
        (3, STAGED_TINY_PROFILE) => {
            if d.provenance_profile != "fixed_linux_retirement_v1" || d.capabilities.len()!=1 || !matches!(d.capabilities.first(),Some(Capability::Tiny{evaluation_release_sha256:Some(_),..})) {return Err(invalid("staged activation requires one Linux paired Tiny capability"));}
            true
        },
        _ => return Err(invalid("unsupported operational activation version")),
    };
    if !matches!(
            d.provenance_profile.as_str(),
            "fixed_linux_retirement_v1" | "test_fixture_only_v1"
        )
        || d.capabilities.is_empty()
        || d.capabilities.len()
            > (if d.provenance_profile == "test_fixture_only_v1" {
                8
            } else {
                3
            })
    {
        return Err(invalid("unsupported operational activation profile"));
    }
    validate_id(&d.target_generation)?;
    validate_id(&d.budget_id)?;
    for h in [
        &d.handoff_id,
        &d.source_authority_sha256,
        &d.target_store_identity_sha256,
        &d.target_release_sha256,
        &d.retirement_plan_sha256,
        &d.retirement_receipt_sha256,
        &d.retirement_completion_sha256,
        &d.capture_manifest_sha256,
        &d.custody_index_sha256,
        &d.obligation_mapping_sha256,
        &d.enrollment_sha256,
        &d.verifier_sha256,
    ] {
        validate_digest(h)?;
    }
    let mut ids = BTreeSet::new();
    let mut routes = BTreeSet::new();
    let mut tiny = false;
    for c in &d.capabilities {
        validate_id(c.id())?;
        validate_digest(c.target())?;
        if !ids.insert(c.id()) {
            return Err(invalid("duplicate operational capability"));
        }
        match c {
            Capability::CatechismCalibration { capability_id, scope_id, execution_id, attempt_id, worker_id,
                specification_sha256, instrument_sha256, request_sha256, .. } => {
                if (d.schema_version, d.profile.as_str()) != (8, CALIBRATION_PROFILE)
                    || capability_id != CALIBRATION_CAPABILITY {
                    return Err(invalid("calibration requires its dedicated capability and activation profile"));
                }
                for id in [scope_id, execution_id, attempt_id, worker_id] { validate_id(id)?; }
                for digest in [specification_sha256, instrument_sha256, request_sha256] { validate_digest(digest)?; }
            }
            Capability::Olmo {campaign,..} => {
                if (d.schema_version,d.profile.as_str()) != (7,OLMO_PROFILE) {
                    return Err(invalid("OLMo capability requires its own activation profile"));
                }
                campaign.validate()?;
            }
            Capability::Provider {
                route,
                model,
                continuation_format,
                adapter_release_sha256,
                account_reference,
                cost_bound_policy_sha256,
                maximum_timeout_seconds,
                maximum_request_bytes,
                maximum_output_tokens,
                minimum_reservation_nano_usd,
                maximum_reservation_nano_usd,
                ..
            } => {
                let (m, f) = crate::investigator::route_identity(route)?;
                validate_digest(adapter_release_sha256)?;
                validate_digest(cost_bound_policy_sha256)?;
                validate_id(account_reference)?;
                if model != m
                    || continuation_format != f
                    || (!routes.insert(route) && d.provenance_profile != "test_fixture_only_v1")
                    || !(1..=7200).contains(maximum_timeout_seconds)
                    || !(1..=4 * 1024 * 1024).contains(maximum_request_bytes)
                    || *maximum_output_tokens == 0
                    || *maximum_output_tokens > 1_000_000
                    || *minimum_reservation_nano_usd <= Money::ZERO
                    || minimum_reservation_nano_usd > maximum_reservation_nano_usd
                {
                    return Err(invalid("invalid bounded paid-provider capability"));
                }
            }
            Capability::Tiny {
                adapter_release_sha256,
                evaluation_release_sha256,
                maximum_timeout_seconds,
                maximum_input_bytes,
                maximum_output_bytes,
                ..
            } => {
                validate_digest(adapter_release_sha256)?;
                if paired != evaluation_release_sha256.is_some()
                    || (paired && (adapter_release_sha256 != training_release
                        || evaluation_release_sha256.as_deref() != Some(evaluation_release))) {
                    return Err(invalid("Tiny release roles differ from activation profile"));
                }
                if tiny
                    || !(1..=3600).contains(maximum_timeout_seconds)
                    || !(1..=crate::tiny::MAX_ARTIFACT_BYTES).contains(maximum_input_bytes)
                    || !(1..=crate::tiny::MAX_ARTIFACT_BYTES).contains(maximum_output_bytes)
                {
                    return Err(invalid("invalid bounded tiny capability"));
                }
                tiny = true;
            }
        }
    }
    if paired && !tiny {
        return Err(invalid("paired activation requires a Tiny capability"));
    }
    Ok(())
}
pub fn current(reader: &impl StateReader) -> Result<Option<(Entity, ActivationData)>, LabError> {
    let Some((_, h)) = crate::handoff::current(reader)? else {
        return Ok(None);
    };
    current_for_handoff(reader, &h)
}
fn current_for_handoff(
    reader: &impl StateReader,
    h: &crate::handoff::HandoffData,
) -> Result<Option<(Entity, ActivationData)>, LabError> {
    let Some(pointer) = read(reader, &key("authority_activation_current", &h.handoff_id))? else {
        return Ok(None);
    };
    let p: CurrentData = parse_stored(&pointer.data)?;
    if p.handoff_id != h.handoff_id {
        return Err(corrupt("operational handoff identity differs"));
    }
    let entity = required(reader, &key("authority_activation", &p.activation_id))?;
    let d: ActivationData = parse_stored(&entity.data)?;
    validate_document(&d.document).map_err(|_| corrupt("stored activation document invalid"))?;
    if entity.version != 1
        || d.activation_id != p.activation_id
        || document_id(&d.document)? != p.activation_id
        || d.document.handoff_id != h.handoff_id
        || d.document.source_authority_sha256 != h.document.source_authority_sha256
        || d.document.target_generation != h.document.target_generation
        || d.document.target_store_identity_sha256 != h.document.target_store_identity_sha256
        || d.document.budget_id != h.document.budget_id
    {
        return Err(corrupt("stored activation source binding differs"));
    }
    if !p.active {
        return Err(conflict("operational activation is revoked"));
    }
    Ok(Some((pointer, d)))
}
pub fn require_active(
    reader: &impl StateReader,
) -> Result<Option<(Entity, ActivationData)>, LabError> {
    let Some((_, h)) = crate::handoff::current(reader)? else {
        return Ok(None);
    };
    let c = current_for_handoff(reader, &h)?;
    if c.is_none() {
        return Err(conflict(
            "bookkeeping handoff has not qualified operational activation",
        ));
    }
    Ok(c)
}
pub fn check_resource(reader: &impl StateReader, resource: ResourceClass) -> Result<(), LabError> {
    if let Some((_, a)) = require_active(reader)? {
        if !a.document.capabilities.iter().any(|c| {
            matches!(
                (resource, c),
                (ResourceClass::Cpu, Capability::Tiny { .. })
                    | (ResourceClass::Cpu, Capability::CatechismCalibration { .. })
                    | (ResourceClass::Gpu, Capability::Olmo { .. })
                    | (ResourceClass::Investigator, Capability::Provider { .. })
            )
        }) {
            return Err(conflict("resource has no activated capability"));
        }
    }
    Ok(())
}
pub fn check_effect(
    reader: &impl StateReader,
    e: &EffectBinding,
) -> Result<ActiveBinding, LabError> {
    let operating = crate::operating_policy::current(reader)?;
    if operating.is_some() && !matches!(&e.effect, Effect::Tiny { .. } | Effect::Provider { .. } | Effect::Olmo { .. } | Effect::CatechismCalibration { .. }) {
        return Err(conflict("effect family is not supported by installed operating policy"));
    }
    let binding = resolve_effect(reader, e, operating.as_ref())?;
    // All branches, including separately enrolled administrative and sandbox
    // effects, must pass the same selection gate. Their enrollment alone cannot
    // add a capability to the installed policy.
    if let Some(policy) = operating {
        policy.require_selected(&binding.capability_id)?;
    }
    Ok(binding)
}

fn resolve_effect(
    reader: &impl StateReader,
    e: &EffectBinding,
    operating: Option<&crate::operating_policy::Document>,
) -> Result<ActiveBinding, LabError> {
    for h in [
        &e.specification_sha256,
        &e.instrument_sha256,
        &e.request_sha256,
    ] {
        validate_digest(h)?;
    }
    let (pointer, a) =
        require_active(reader)?.ok_or_else(|| conflict("no imported operational activation"))?;
    if a.document.profile == CALIBRATION_PROFILE
        && (!matches!(e.effect, Effect::CatechismCalibration { .. })
            || operating.is_none_or(|p| p.maximum_cpu_jobs != 2 || p.maximum_gpu_jobs != 0
                || p.capabilities.as_slice() != [CALIBRATION_CAPABILITY])) {
        return Err(conflict("calibration requires its selected CPU-only operating policy"));
    }
    if matches!(e.effect,Effect::Olmo { .. }) && operating.is_none_or(|policy| policy.maximum_gpu_jobs != 1) {
        return Err(conflict("OLMo requires a selected one-GPU operating policy"));
    }
    if is_kimi_session_composite(&a.document) && operating.is_none() {
        return Err(conflict("Kimi session activation requires an installed operating policy"));
    }
    if let Effect::AdminRegistry{instrument,request_bytes}=&e.effect {
        return crate::admin_registry::activation(reader,e,instrument,*request_bytes);
    }
    if let Effect::Provisioning { instrument, request_bytes } = &e.effect {
        return crate::reserved_paid::provisioning_activation(reader, e, instrument, *request_bytes);
    }
    if let Effect::SandboxTiny {
        instrument,
        transport,
        operation,
        request_bytes,
    } = &e.effect
    {
        crate::remote::validate_sandbox_instrument(transport)?;
        let (_, enrolled) = crate::sandbox::enrollment(reader, &transport.target)?;
        if enrolled.document.activation_id.as_deref() != Some(a.activation_id.as_str())
            || enrolled.document.handoff_id.as_deref() != Some(a.document.handoff_id.as_str())
            || instrument.adapter_release_sha256 != enrolled.document.numerical_release_sha256
            || instrument.timeout_seconds
                > transport.target.sandbox.as_ref().unwrap().lifetime_seconds
            || *request_bytes > crate::execution::MAX_OBJECT_BYTES
            || !matches!(
                operation.as_str(),
                "initialize" | "train" | "fork" | "evaluate"
            )
            || e.resource_class != ResourceClass::Cpu
            || e.reservation_nano_usd != enrolled.document.maximum_reservation_nano_usd
            || transport.reservation_nano_usd != e.reservation_nano_usd
            || transport.specification_sha256 != e.specification_sha256
            || transport.request_sha256 != e.request_sha256
        {
            return Err(conflict(
                "Sandbox effect is outside exact paid target/numerical enrollment",
            ));
        }
        return Ok(ActiveBinding {
            handoff_id: a.document.handoff_id,
            activation_id: a.activation_id,
            current_version: pointer.version,
            capability_id: format!("sandbox-{}", enrolled.enrollment_id),
            target_enrollment_sha256: enrolled.enrollment_id,
            source_fence_fingerprint_sha256: a.fence.source_fence_fingerprint_sha256,
        });
    }
    for c in &a.document.capabilities {
        if operating.as_ref().is_some_and(|policy| !policy.capabilities.iter().any(|id| id == c.id())) {
            continue;
        }
        let matched = match (c, &e.effect) {
            (Capability::CatechismCalibration { specification_sha256, instrument_sha256, request_sha256, .. },
                Effect::CatechismCalibration { request_bytes }) => {
                e.resource_class == ResourceClass::Cpu
                    && e.reservation_nano_usd.get() == CALIBRATION_RESERVATION_NANO_USD
                    && (1..=crate::execution::MAX_OBJECT_BYTES).contains(request_bytes)
                    && &e.specification_sha256 == specification_sha256
                    && &e.instrument_sha256 == instrument_sha256
                    && &e.request_sha256 == request_sha256
            }
            (Capability::Olmo {campaign,..},Effect::Olmo { role,request_bytes }) =>
                crate::olmo_recovery::accepts_effect(reader,&a.activation_id,campaign,*role,e,*request_bytes)?,

            (
                Capability::Provider {
                    route,
                    model,
                    continuation_format,
                    adapter_release_sha256,
                    account_reference,
                    maximum_timeout_seconds,
                    maximum_request_bytes,
                    maximum_output_tokens,
                    minimum_reservation_nano_usd,
                    maximum_reservation_nano_usd,
                    ..
                },
                Effect::Provider {
                    instrument,
                    request_bytes,
                    maximum_output_tokens: output,
                },
            ) => {
                instrument.validate()?;
                e.resource_class == ResourceClass::Investigator
                    && ((a.document.provenance_profile == "fixed_linux_retirement_v1"
                        && instrument.transport_profile == crate::provider::LIVE_TRANSPORT_PROFILE
                        && (if is_kimi_session_composite(&a.document) {
                            instrument.profile == crate::provider::CAPPED_KIMI_SESSION && instrument.schema_version == 4
                        } else { instrument.schema_version == 2 })
                        && instrument.account_reference.as_ref() == Some(account_reference))
                        || (a.document.provenance_profile == "test_fixture_only_v1"
                            && instrument.transport_profile
                                == crate::provider::FIXED_TRANSPORT_PROFILE
                            && instrument.schema_version == 1
                            && instrument.account_reference.is_none()))
                    && &instrument.route == route
                    && &instrument.model == model
                    && &instrument.continuation_format == continuation_format
                    && &instrument.adapter_release_sha256 == adapter_release_sha256
                    && instrument.timeout_seconds <= *maximum_timeout_seconds
                    && *request_bytes > 0
                    && request_bytes <= maximum_request_bytes
                    && *output > 0
                    && output <= maximum_output_tokens
                    && e.reservation_nano_usd >= *minimum_reservation_nano_usd
                    && e.reservation_nano_usd <= *maximum_reservation_nano_usd
            }
            (
                Capability::Tiny {
                    adapter_release_sha256,
                    evaluation_release_sha256,
                    maximum_timeout_seconds,
                    maximum_input_bytes,
                    maximum_output_bytes,
                    maximum_reservation_nano_usd,
                    ..
                },
                Effect::Tiny {
                    instrument,
                    operation,
                    request_bytes,
                },
            ) => {
                let input = instrument
                    .inputs
                    .iter()
                    .try_fold(*request_bytes, |s, i| s.checked_add(i.size_bytes))
                    .ok_or_else(|| invalid("tiny input overflow"))?;
                let output = instrument
                    .outputs
                    .iter()
                    .try_fold(0u64, |s, i| s.checked_add(i.maximum_bytes))
                    .ok_or_else(|| invalid("tiny output overflow"))?;
                e.resource_class == ResourceClass::Cpu
                    && instrument.profile == crate::tiny::PROFILE
                    && release_for_operation(adapter_release_sha256, evaluation_release_sha256.as_deref(), operation)
                        == Some(instrument.adapter_release_sha256.as_str())
                    && instrument.timeout_seconds <= *maximum_timeout_seconds
                    && input <= *maximum_input_bytes
                    && output <= *maximum_output_bytes
                    && e.reservation_nano_usd <= *maximum_reservation_nano_usd
            }
            _ => false,
        };
        if matched {
            return Ok(ActiveBinding {
                handoff_id: a.document.handoff_id,
                activation_id: a.activation_id,
                current_version: pointer.version,
                capability_id: c.id().into(),
                target_enrollment_sha256: c.target().into(),
                source_fence_fingerprint_sha256: a.fence.source_fence_fingerprint_sha256,
            });
        }
    }
    Err(conflict(
        "exact effect is outside activated capability bounds",
    ))
}
pub fn check_admitted(reader: &impl StateReader, b: &AdmittedEffect) -> Result<(), LabError> {
    let current = selected_effect(reader, &b.effect, b.policy_selection.as_ref())?;
    if current == b.activation {
        return Ok(());
    }
    if b.effect.resource_class == ResourceClass::Cpu
        && b.effect.reservation_nano_usd == Money::ZERO
        && matches!(&b.effect.effect, Effect::Tiny { instrument, .. }
            if matches!(instrument.adapter_release_sha256.as_str(), POLICY_TRAIN | POLICY_DRAW))
        && crate::operating_policy::same_tiny_authority_after_renewal(reader, &b.activation, &current)?
    {
        return Ok(());
    }
    Err(conflict("effect activation or target changed"))
}
pub fn scope_admission(
    reader: &impl StateReader,
    command: &Envelope,
    scope_id: &str,
    entries: &[ScopeEntry],
    effects: Option<&BTreeMap<String, EffectBinding>>,
) -> Result<Option<Entity>, LabError> {
    scope_admission_selected(reader, command, scope_id, entries, effects, None)
}

fn selected_effect(
    reader: &impl StateReader, effect: &EffectBinding, selection: Option<&PolicySelection>,
) -> Result<ActiveBinding, LabError> {
    match selection {
        Some(PolicySelection::Publication(selection)) => selection.check_effect(reader, effect),
        Some(PolicySelection::Import(selection)) => selection.check_effect(reader, effect),
        None => check_effect(reader, effect)
    }
}

pub(crate) fn scope_admission_selected(
    reader: &impl StateReader, command: &Envelope, scope_id: &str, entries: &[ScopeEntry],
    effects: Option<&BTreeMap<String, EffectBinding>>, selection: Option<&PolicySelection>,
) -> Result<Option<Entity>, LabError> {
    if crate::handoff::current(reader)?.is_none() {
        if effects.is_some() {
            return Err(invalid("operational evidence without handoff"));
        }
        return Ok(None);
    }
    let effects =
        effects.ok_or_else(|| invalid("handoff scope needs owned qualified effect evidence"))?;
    if effects.len() != entries.len() {
        return Err(invalid("operational scope effect coverage differs"));
    }
    let mut admitted = BTreeMap::new();
    for entry in entries {
        let e = effects
            .get(&entry.specification_sha256)
            .ok_or_else(|| invalid("operational effect missing"))?;
        if e.specification_sha256 != entry.specification_sha256
            || e.instrument_sha256 != entry.instrument_sha256
            || e.request_sha256 != entry.request_sha256
            || e.resource_class != entry.resource_class
            || e.reservation_nano_usd != entry.maximum_reservation_nano_usd
        {
            return Err(conflict("operational effect differs from exact scope"));
        }
        if matches!(e.effect, Effect::CatechismCalibration { .. }) {
            let (_, current) = require_active(reader)?
                .ok_or_else(|| conflict("calibration requires current activation"))?;
            if entries.len() != 1 || selection.is_some() || entry.remote_tiny_transport.is_some()
                || entry.source_model_id.is_some()
                || !matches!(current.document.capabilities.as_slice(),
                    [Capability::CatechismCalibration { scope_id: enrolled, .. }] if enrolled == scope_id) {
                return Err(conflict("calibration scope differs from the enrolled single CPU execution"));
            }
        }
        let a = selected_effect(reader, e, selection)?;
        require_precondition(command, &key("authority_activation_current", &a.handoff_id))?;
        admitted.insert(
            entry.specification_sha256.clone(),
            AdmittedEffect {
                effect: e.clone(),
                activation: a,
                policy_selection: selection.cloned(),
            },
        );
    }
    let k = key("operational_scope", scope_id);
    absent(reader, &k)?;
    require_precondition(command, &k)?;
    Ok(Some(created(
        "operational_scope",
        scope_id,
        to_value(OperationalScope {
            scope_id: scope_id.into(),
            entries: admitted,
        })?,
    )))
}
pub fn selected(
    reader: &impl StateReader,
    scope_id: &str,
    spec: &str,
) -> Result<Option<AdmittedEffect>, LabError> {
    if crate::handoff::current(reader)?.is_none() {
        return Ok(None);
    }
    let entity = required(reader, &key("operational_scope", scope_id))?;
    let data: OperationalScope = parse_stored(&entity.data)?;
    if entity.version != 1 || data.scope_id != scope_id {
        return Err(corrupt("operational scope identity differs"));
    }
    let e = data
        .entries
        .get(spec)
        .ok_or_else(|| conflict("operational scope entry missing"))?;
    check_admitted(reader, e)?;
    Ok(Some(e.clone()))
}
pub fn execution_binding(
    reader: &impl StateReader,
    e: &crate::execution::ExecutionData,
) -> Result<Option<AdmittedEffect>, LabError> {
    if e.current_attempt_id != e.first_attempt_id {
        if let Some(b) = crate::calibration_replacement::retained(reader, &e.current_attempt_id)? {
            crate::calibration_replacement::check_execution(&b, e)?;
            check_admitted(reader, &b.admitted)?;
            return Ok(Some(b.admitted));
        }
    }
    let Some(mut expected) = selected(reader, &e.scope_id, &e.specification_sha256)? else {
        return Ok(None);
    };
    let entity = required(reader, &key("operational_execution", &e.execution_id))?;
    let bound: OperationalExecution = parse_stored(&entity.data)?;
    if entity.version != 1
        || bound.execution_id != e.execution_id
        || bound.admitted != expected
        || expected.effect.instrument_sha256 != e.instrument_sha256
        || expected.effect.request_sha256 != e.request_sha256
        || expected.effect.resource_class != e.resource_class
        || expected.effect.reservation_nano_usd != e.reservation_nano_usd
    {
        return Err(corrupt("operational execution binding differs"));
    }
    // Validate the retained origin before returning the live fence binding.
    // Only the provider-only renewal allowed by selected() may differ.
    expected.activation = selected_effect(reader, &expected.effect, expected.policy_selection.as_ref())?;
    Ok(Some(expected))
}
fn private_marks(
    reader: &impl StateReader,
    objects: &[PrivateRef],
) -> Result<Vec<Entity>, LabError> {
    let mut seen = BTreeSet::new();
    let mut writes = vec![];
    for o in objects {
        validate_digest(&o.sha256)?;
        if o.size_bytes > 128 * 1024 * 1024 || !seen.insert(&o.sha256) {
            return Err(invalid("invalid activation private custody"));
        }
        let k = key("private_archive", &o.sha256);
        let data = json!({"sha256":o.sha256,"bytes":o.size_bytes,"classification":"legacy_private_archive_v1"});
        if let Some(existing) = read(reader, &k)? {
            let old: crate::handoff::PrivateArchiveData = parse_stored(&existing.data)?;
            if old.sha256 != o.sha256
                || old.bytes != o.size_bytes
                || old.classification != "legacy_private_archive_v1"
            {
                return Err(conflict("private archive identity differs"));
            }
        } else {
            writes.push(created("private_archive", &o.sha256, data));
        }
    }
    Ok(writes)
}
pub fn decide(
    command: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    validate_envelope(command)?;
    for (entity_key, expected_version) in &command.preconditions {
        if read(reader, entity_key)?.map_or(0, |entity| entity.version) != *expected_version {
            return Err(conflict("activation entity-version precondition failed"));
        }
    }
    let (opening_entity, opening) = crate::handoff::current(reader)?
        .ok_or_else(|| conflict("activation requires imported opening"))?;
    let pointer_key = key("authority_activation_current", &opening.handoff_id);
    match request(command)? {
        Command::Activate(p) => {
            let Evidence::Activate {
                document,
                fence,
                origin_sha256,
                private_objects,
            } = evidence
            else {
                return Err(invalid("fixed verified activation evidence required"));
            };
            validate_document(document)?;
            validate_digest(origin_sha256)?;
            validate_digest(&fence.source_fence_fingerprint_sha256)?;
            if document_id(document)? != p.activation_sha256
                || document.handoff_id != opening.handoff_id
                || document.source_authority_sha256 != opening.document.source_authority_sha256
                || document.budget_id != opening.document.budget_id
                || document.target_generation != opening.document.target_generation
                || document.target_store_identity_sha256
                    != opening.document.target_store_identity_sha256
                || document.target_release_sha256 != opening.document.target_release_sha256
                || fence.retirement_plan_sha256 != document.retirement_plan_sha256
                || fence.target_generation != document.target_generation
                || fence.target_release_sha256 != document.target_release_sha256
                || fence.boot_id.is_empty()
                || fence.boot_id.len() > 64
            {
                return Err(conflict(
                    "activation source, retirement or target identity differs",
                ));
            }
            let control = required(reader, "lab:control")?;
            let pause: LabPause = parse_stored(&control.data)?;
            if !pause.paused {
                return Err(conflict("activation requires paused lab"));
            }
            let (budget, _) = crate::execution::budget(reader, &document.budget_id)?;
            for k in [&opening_entity.key, &pointer_key, &budget.key, &control.key] {
                require_precondition(command, k)?;
            }
            let ak = key("authority_activation", &p.activation_sha256);
            require_precondition(command, &ak)?;
            absent(reader, &ak)?;
            let old = read(reader, &pointer_key)?;
            if old
                .as_ref()
                .is_some_and(|e| e.data.get("active") == Some(&json!(true)))
            {
                return Err(conflict("revoke active policy before replacement"));
            }
            let pointer = to_value(CurrentData {
                handoff_id: opening.handoff_id.clone(),
                activation_id: p.activation_sha256.clone(),
                active: true,
            })?;
            let mut writes = private_marks(reader, private_objects)?;
            writes.push(created(
                "authority_activation",
                &p.activation_sha256,
                to_value(ActivationData {
                    activation_id: p.activation_sha256.clone(),
                    document: document.clone(),
                    fence: fence.clone(),
                    origin_sha256: origin_sha256.clone(),
                })?,
            ));
            writes.push(match old {
                Some(e) => changed(e, pointer)?,
                None => created("authority_activation_current", &opening.handoff_id, pointer),
            });
            Ok(Transition {
                writes,
                outcome: json!({"activation_id":p.activation_sha256,"active":true,"lab_paused":true,"dispatch_authorized":false,"funding_changed":false,"imported_work_dispatchable":false}),
            })
        }
        Command::Revoke(p) => {
            let Evidence::Revoke {
                reason_sha256,
                size_bytes,
                origin_sha256,
                private_objects,
            } = evidence
            else {
                return Err(invalid("owned reason required"));
            };
            if reason_sha256 != &p.reason_sha256 || *size_bytes == 0 || *size_bytes > 1024 * 1024 {
                return Err(invalid("revocation reason differs"));
            }
            let old = required(reader, &pointer_key)?;
            require_precondition(command, &pointer_key)?;
            let mut data: CurrentData = parse_stored(&old.data)?;
            if data.activation_id != p.activation_id
                || data.handoff_id != opening.handoff_id
                || !data.active
            {
                return Err(conflict("activation is not current and active"));
            }
            data.active = false;
            validate_digest(origin_sha256)?;
            let mut writes = private_marks(reader, private_objects)?;
            writes.push(changed(old, to_value(data)?)?);
            writes.push(created("authority_activation_revocation",&command.command_id,json!({"activation_id":p.activation_id,"reason_sha256":p.reason_sha256,"origin_sha256":origin_sha256,"effect_cancellation_claimed":false})));
            Ok(Transition {
                writes,
                outcome: json!({"activation_id":p.activation_id,"active":false,"dispatch_authorized":false,"effects_cancelled":false,"obligations_preserved":true}),
            })
        }
        Command::Observe(p) => {
            let Evidence::Observe {
                imported,
                original_attempt_id,
                origin_sha256,
                private_objects,
            } = evidence
            else {
                return Err(invalid("owned imported observation evidence required"));
            };
            let now = required(reader, &key("imported_obligation", &p.imported_id))?;
            require_precondition(command, &now.key)?;
            if &now != imported || original_attempt_id != &p.source_attempt_id {
                return Err(conflict("imported observation source changed"));
            }
            let d: crate::handoff::ImportedObligationData = parse_stored(&now.data)?;
            let a = d
                .source
                .attempts
                .iter()
                .find(|a| a.source_attempt_id == p.source_attempt_id)
                .ok_or_else(|| invalid("original attempt missing"))?;
            if d.handoff_id != opening.handoff_id {
                return Err(conflict("imported observation belongs to another source"));
            }
            let k = key("imported_observation", &p.observation_id);
            absent(reader, &k)?;
            require_precondition(command, &k)?;
            validate_digest(origin_sha256)?;
            let mut writes = private_marks(reader, private_objects)?;
            writes.push(created("imported_observation",&p.observation_id,json!({"observation_id":p.observation_id,"imported_id":p.imported_id,"source_attempt_id":p.source_attempt_id,"profile":OBSERVER,"owner":d.reconciliation_owner,"original_status":a.source_status,"known_cost_nano_usd":a.known_cost_nano_usd,"receipt_inventory_sha256":a.receipt_inventory_sha256,"origin_sha256":origin_sha256,"remote_observation_performed":false,"fresh_remote_outcome":"unknown","holds_released":false,"capacity_released":false,"settled":false,"dispatch_authorized":false})));
            Ok(Transition {
                writes,
                outcome: json!({"observation_id":p.observation_id,"imported_id":p.imported_id,"source_attempt_id":p.source_attempt_id,"profile":OBSERVER,"fresh_remote_outcome":"unknown","dispatch_authorized":false,"obligations_preserved":true}),
            })
        }
    }
}

#[path="activation_staged_gate.rs"]
mod staged_gate;
pub(crate) use staged_gate::require_staged_admission;
