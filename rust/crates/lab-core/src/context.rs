//! Exact future-request context retention. This is local preparation, not a
//! provider effect or an acknowledgement. The caller-facing envelope contains
//! selections, never claimed compiler verification. The store constructs trusted
//! evidence from privately compiled and retained artifacts, outside its writer.

use super::*;
use crate::science::{self, GrantBinding};

pub const MAX_MESSAGES: usize = 16;
pub const MAX_INVENTORY_GRANTS: usize = 64;
pub const MAX_MATERIALS: usize = 65;
pub const MAX_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_SOURCE_BYTES: u64 = 1024 * 1024;
pub const MAX_REQUEST_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_OUTPUT_TOKENS: u32 = 65_536;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum FreshRequestProfile {
    #[serde(rename = "kimi_first_turn_max_price_v1")]
    KimiFirstTurnMaxPriceV1,
    #[serde(rename = "kimi_session_max_price_v1")]
    KimiSessionMaxPriceV1,
    #[serde(rename = "kimi_session_max_price_web_off_v2")]
    KimiSessionMaxPriceWebOffV2,
}

impl FreshRequestProfile {
    pub fn is_kimi_session(self) -> bool {
        matches!(self, Self::KimiSessionMaxPriceV1 | Self::KimiSessionMaxPriceWebOffV2)
    }
}

fn present_request_profile<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<FreshRequestProfile>, D::Error> {
    let name = String::deserialize(deserializer)?;
    FreshRequestProfile::deserialize(serde::de::value::StringDeserializer::<D::Error>::new(name))
        .map(Some)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContextRequest {
    pub context_id: String,
    pub investigation_id: String,
    pub message_ids: Vec<String>,
    pub inventory_grant_ids: Vec<String>,
    pub include_scientific_head: bool,
    pub route: String,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present_request_profile")]
    pub request_profile: Option<FreshRequestProfile>,
    pub max_output_tokens: u32,
    pub max_source_bytes: u64,
    pub ordered_ids: Vec<String>,
    pub pinned_ids: Vec<String>,
    pub excluded_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_policy: Option<crate::investigator_tools::ToolPolicy>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MessageBinding {
    pub message_id: String,
    pub version: u64,
    pub insertion_session_version: u64,
    pub sha256: String,
    pub source_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HeadBinding {
    pub version: u64,
    pub head: science::HeadData,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MaterialBinding {
    pub id: String,
    pub group: String,
    pub sha256: String,
    pub source_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    pub investigation_id: String,
    pub human_session_id: String,
    pub input_cutoff_session_version: u64,
    pub messages: Vec<MessageBinding>,
    pub scientific_head: Option<HeadBinding>,
    pub grant_bindings: Vec<GrantBinding>,
    pub inventory: Vec<MaterialBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub experiment_permits: Vec<crate::experiments::PermitBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub record_scopes: Vec<crate::investigator_tools::RecordScopeBinding>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VerifiedContextEvidence {
    pub bindings: Bindings,
    pub request_sha256: String,
    pub request_bytes: u64,
    pub manifest_sha256: String,
    pub manifest_bytes: u64,
    pub compiler_version: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResearchContextData {
    pub policy: ContextRequest,
    pub bindings: Bindings,
    pub request_sha256: String,
    pub request_bytes: u64,
    pub manifest_sha256: String,
    pub manifest_bytes: u64,
    pub compiler_version: String,
    pub status: String,
    pub dispatch_authorized: bool,
    pub delivery: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageData {
    session_id: String,
    message_id: String,
    content: String,
    insertion_session_version: u64,
    #[serde(default, deserialize_with = "crate::supplied_focus_version")]
    routing_focus_version: Option<u64>,
    routing_investigation_id: Option<String>,
}

pub fn is_command(command_type: &str) -> bool {
    command_type == "context.retain"
}

fn unique_ids(values: &[String], minimum: usize, maximum: usize) -> Result<(), LabError> {
    if values.len() < minimum || values.len() > maximum {
        return Err(invalid("context identity count exceeds its bound"));
    }
    let mut seen = BTreeSet::new();
    for value in values {
        validate_id(value)?;
        if !seen.insert(value) {
            return Err(invalid("context identities must be unique"));
        }
    }
    Ok(())
}

pub fn request(envelope: &Envelope) -> Result<ContextRequest, LabError> {
    if !is_command(&envelope.command_type) {
        return Err(invalid("unsupported context command type"));
    }
    let p: ContextRequest = payload(&envelope.payload)?;
    validate_id(&p.context_id)?;
    validate_id(&p.investigation_id)?;
    unique_ids(&p.message_ids, 1, MAX_MESSAGES)?;
    unique_ids(&p.inventory_grant_ids, 0, MAX_INVENTORY_GRANTS)?;
    if let Some(policy) = &p.tool_policy {
        crate::investigator_tools::validate_policy(policy)?;
        if policy.evidence_grant_ids.iter().any(|id| {
            !p.inventory_grant_ids.contains(id) || p.excluded_ids.contains(&format!("grant:{id}"))
        }) {
            return Err(invalid(
                "tool evidence must be admitted and not explicitly excluded",
            ));
        }
    }
    if !matches!(
        p.route.as_str(),
        "anthropic_direct" | "openrouter_inferencenet"
    ) {
        return Err(invalid("unsupported context provider route"));
    }
    if p.request_profile.is_some()
        && p.route != "openrouter_inferencenet"
    {
        return Err(invalid("capped Kimi context requires the InferenceNet route"));
    }
    if p.max_output_tokens == 0
        || p.max_output_tokens > MAX_OUTPUT_TOKENS
        || p.max_source_bytes == 0
        || p.max_source_bytes > MAX_SOURCE_BYTES
    {
        return Err(invalid("context token or source-byte bound is invalid"));
    }
    let mut inventory: BTreeSet<String> = p
        .inventory_grant_ids
        .iter()
        .map(|id| format!("grant:{id}"))
        .collect();
    if p.include_scientific_head {
        inventory.insert("scientific_head".into());
    }
    for choices in [&p.ordered_ids, &p.pinned_ids, &p.excluded_ids] {
        if choices.len() > MAX_MATERIALS {
            return Err(invalid("context selections exceed 65"));
        }
        let mut seen = BTreeSet::new();
        for id in choices {
            if !inventory.contains(id) || !seen.insert(id) {
                return Err(invalid(
                    "context selections must be unique inventory members",
                ));
            }
        }
    }
    let ordered: BTreeSet<_> = p.ordered_ids.iter().collect();
    if p.pinned_ids.iter().any(|id| !ordered.contains(id))
        || p.excluded_ids.iter().any(|id| ordered.contains(id))
    {
        return Err(invalid(
            "pins must be selected and exclusions must not be selected",
        ));
    }
    Ok(p)
}

pub fn validate(envelope: &Envelope) -> Result<(), LabError> {
    request(envelope).map(|_| ())
}

fn collect(
    reader: &impl StateReader,
    investigation_id: &str,
    message_ids: &[String],
    inventory_grant_ids: &[String],
    include_scientific_head: bool,
) -> Result<Bindings, LabError> {
    validate_id(investigation_id)?;
    unique_ids(message_ids, 1, MAX_MESSAGES)?;
    unique_ids(inventory_grant_ids, 0, MAX_INVENTORY_GRANTS)?;
    let (_, investigation_data) = investigation(reader, investigation_id)?;
    let session = required(reader, &key("session", &investigation_data.session_id))?;
    let session_data: SessionCreate = parse_stored(&session.data)?;
    if session_data.session_id != investigation_data.session_id {
        return Err(corrupt("context owner session differs"));
    }
    let mut messages = Vec::with_capacity(message_ids.len());
    for id in message_ids {
        let entity = required(reader, &key("message", id))?;
        let data: MessageData = parse_stored(&entity.data)?;
        if entity.version != 1
            || data.message_id != *id
            || validate_content(&data.content).is_err()
            || data.insertion_session_version < 2
            || data.insertion_session_version > session.version
            || data.routing_focus_version.is_some() != entity.data.get("routing_investigation_id").is_some()
            || data.routing_focus_version.is_some_and(|v| v > i64::MAX as u64)
            || data.routing_investigation_id.as_ref().is_some_and(|id|
                data.routing_focus_version == Some(0) || validate_id(id).is_err())
        {
            return Err(corrupt(
                "context message identity, content or insertion version is invalid",
            ));
        }
        if data.session_id != session_data.session_id {
            return Err(conflict("context message belongs to another human session"));
        }
        messages.push(MessageBinding {
            message_id: id.clone(),
            version: entity.version,
            insertion_session_version: data.insertion_session_version,
            sha256: format!("{:x}", Sha256::digest(data.content.as_bytes())),
            source_bytes: data.content.len() as u64,
        });
    }
    let mut grants = BTreeMap::new();
    let mut inventory = BTreeMap::new();
    let scientific_head = if include_scientific_head {
        let (entity, head) = science::current_scientific_head(reader, investigation_id)?;
        for binding in &head.grant_bindings {
            grants.insert(binding.grant_id.clone(), binding.clone());
        }
        inventory.insert(
            "scientific_head".to_owned(),
            MaterialBinding {
                id: "scientific_head".into(),
                group: "prior_work".into(),
                sha256: head.history_sha256.clone(),
                source_bytes: head.history_bytes,
            },
        );
        Some(HeadBinding {
            version: entity.version,
            head,
        })
    } else {
        None
    };
    for id in inventory_grant_ids {
        let (entity, data) = science::scientific_grant(reader, id)?;
        crate::disclosure::require_disclosable(reader, &data.artifact_sha256)?;
        if !data.active || data.investigation_id != investigation_id {
            return Err(conflict(
                "context grant is revoked or belongs to another investigation",
            ));
        }
        grants.insert(
            id.clone(),
            GrantBinding {
                grant_id: id.clone(),
                artifact_sha256: data.artifact_sha256.clone(),
                version: entity.version,
            },
        );
        let material_id = format!("grant:{id}");
        inventory.insert(
            material_id.clone(),
            MaterialBinding {
                id: material_id,
                group: "evidence".into(),
                sha256: data.artifact_sha256,
                source_bytes: data.size_bytes,
            },
        );
    }
    if grants.len() > science::MAX_GRANTS {
        return Err(invalid("context inherited grant union exceeds 64"));
    }
    Ok(Bindings {
        investigation_id: investigation_id.into(),
        human_session_id: session_data.session_id,
        input_cutoff_session_version: session.version,
        messages,
        scientific_head,
        grant_bindings: grants.into_values().collect(),
        inventory: inventory.into_values().collect(),
        experiment_permits: vec![],
        record_scopes: vec![],
    })
}

fn check_preconditions(envelope: &Envelope, reader: &impl StateReader) -> Result<(), LabError> {
    for (entity_key, expected) in &envelope.preconditions {
        let actual = read(reader, entity_key)?
            .map(|entity| entity.version)
            .unwrap_or(0);
        if actual != *expected {
            return Err(conflict("entity-version precondition failed"));
        }
    }
    Ok(())
}
fn required_bindings_preconditions(
    envelope: &Envelope,
    bindings: &Bindings,
) -> Result<(), LabError> {
    for message in &bindings.messages {
        require_precondition(envelope, &key("message", &message.message_id))?;
    }
    for grant in &bindings.grant_bindings {
        require_precondition(envelope, &key("scientific_grant", &grant.grant_id))?;
    }
    for permit in &bindings.experiment_permits {
        require_precondition(envelope, &key("experiment_permit", &permit.permit_id))?;
    }
    if bindings.scientific_head.is_some() {
        require_precondition(
            envelope,
            &key("scientific_head", &bindings.investigation_id),
        )?;
    }
    Ok(())
}
fn selected_size(policy: &ContextRequest, bindings: &Bindings) -> Result<(), LabError> {
    let mut total: u64 = bindings
        .messages
        .iter()
        .map(|message| message.source_bytes)
        .sum();
    for id in &policy.ordered_ids {
        let material = bindings
            .inventory
            .iter()
            .find(|material| &material.id == id)
            .ok_or_else(|| invalid("selected context material is absent"))?;
        total = total
            .checked_add(material.source_bytes)
            .ok_or_else(|| invalid("context source-byte total overflow"))?;
    }
    if total > policy.max_source_bytes {
        return Err(invalid(
            "selected complete context exceeds source-byte budget",
        ));
    }
    Ok(())
}

/// Snapshot bounded, explicitly supplied inputs. No body is read for an omitted
/// artifact. Grant metadata is not proof of wire delivery or complete lab scope.
pub fn capture(envelope: &Envelope, reader: &impl StateReader) -> Result<Bindings, LabError> {
    validate_envelope(envelope)?;
    let policy = request(envelope)?;
    check_preconditions(envelope, reader)?;
    let context_key = key("research_context", &policy.context_id);
    require_precondition(envelope, &context_key)?;
    absent(reader, &context_key)?;
    let mut bindings = collect(
        reader,
        &policy.investigation_id,
        &policy.message_ids,
        &policy.inventory_grant_ids,
        policy.include_scientific_head,
    )?;
    if let Some(policy) = &policy.tool_policy {
        bindings.experiment_permits = crate::experiments::capture_permits(
            reader,
            &bindings.investigation_id,
            &policy.experiment_permit_ids,
        )?;
        let (scopes, facts) = crate::investigator_tools::capture_record_scope(
            reader,
            &bindings.investigation_id,
            &policy.record_ids,
        )?;
        for entity in facts {
            require_precondition(envelope, &entity.key)?;
        }
        bindings.record_scopes = scopes;
    }
    required_bindings_preconditions(envelope, &bindings)?;
    selected_size(&policy, &bindings)?;
    Ok(bindings)
}

/// Validate exact frozen source bindings against current grants/head/messages.
/// Appended human messages may advance the parent session without changing the
/// retained cutoff; selected messages must already exist at that cutoff.
pub fn validate_context_bindings_current(
    reader: &impl StateReader,
    bindings: &Bindings,
) -> Result<(), LabError> {
    validate_context_access(reader, bindings)?;
    if let Some(bound) = &bindings.scientific_head {
        let (entity, head) = science::current_scientific_head(reader, &bindings.investigation_id)?;
        if entity.version != bound.version || head != bound.head {
            return Err(conflict("prepared context scientific head changed"));
        }
    }
    Ok(())
}

/// Read access to a retained request preserves its original scientific head.
/// A newer scientific revision is not a reason to rewrite or hide old request
/// bytes. Current exact grants, message ownership and the original input cutoff
/// still apply. This metadata check does not verify scientific artifact bytes.
pub fn validate_context_access(
    reader: &impl StateReader,
    bindings: &Bindings,
) -> Result<(), LabError> {
    if bindings.input_cutoff_session_version == 0
        || bindings.input_cutoff_session_version > i64::MAX as u64
    {
        return Err(invalid("context input cutoff is invalid"));
    }
    let message_ids: Vec<_> = bindings
        .messages
        .iter()
        .map(|message| message.message_id.clone())
        .collect();
    let mut inventory_grant_ids = Vec::new();
    for material in &bindings.inventory {
        if material.id == "scientific_head" {
            continue;
        }
        let id = material
            .id
            .strip_prefix("grant:")
            .ok_or_else(|| invalid("unsupported context inventory identity"))?;
        inventory_grant_ids.push(id.to_owned());
    }
    let mut actual = collect(
        reader,
        &bindings.investigation_id,
        &message_ids,
        &inventory_grant_ids,
        false,
    )?;
    crate::experiments::check_permit_bindings(
        reader,
        &bindings.investigation_id,
        &bindings.experiment_permits,
    )?;
    actual.experiment_permits = bindings.experiment_permits.clone();
    crate::investigator_tools::check_record_scopes(
        reader,
        &bindings.investigation_id,
        &bindings.record_scopes,
    )?;
    actual.record_scopes = bindings.record_scopes.clone();
    if actual.input_cutoff_session_version < bindings.input_cutoff_session_version
        || actual.messages.iter().any(|message| {
            message.insertion_session_version > bindings.input_cutoff_session_version
        })
    {
        return Err(conflict("context messages exceed the frozen input cutoff"));
    }
    if let Some(bound) = &bindings.scientific_head {
        if bound.version == 0 || bound.version > i64::MAX as u64 {
            return Err(invalid("context scientific-head version is invalid"));
        }
        science::validate_head_data(&bindings.investigation_id, &bound.head)?;
        crate::disclosure::require_disclosable(reader, &bound.head.history_sha256)?;
        let mut grants: BTreeMap<_, _> = actual
            .grant_bindings
            .into_iter()
            .map(|binding| (binding.grant_id.clone(), binding))
            .collect();
        for binding in &bound.head.grant_bindings {
            let (entity, grant) = science::scientific_grant(reader, &binding.grant_id)?;
            crate::disclosure::require_disclosable(reader, &grant.artifact_sha256)?;
            if !grant.active
                || grant.investigation_id != bindings.investigation_id
                || entity.version != binding.version
                || grant.artifact_sha256 != binding.artifact_sha256
            {
                return Err(conflict(
                    "retained context source grant was revoked or changed",
                ));
            }
            grants.insert(binding.grant_id.clone(), binding.clone());
        }
        if grants.len() > science::MAX_GRANTS {
            return Err(invalid("context inherited grant union exceeds 64"));
        }
        actual.grant_bindings = grants.into_values().collect();
        actual.inventory.push(MaterialBinding {
            id: "scientific_head".into(),
            group: "prior_work".into(),
            sha256: bound.head.history_sha256.clone(),
            source_bytes: bound.head.history_bytes,
        });
        actual.inventory.sort_by(|a, b| a.id.cmp(&b.id));
        actual.scientific_head = Some(bound.clone());
    }
    actual.input_cutoff_session_version = bindings.input_cutoff_session_version;
    if &actual != bindings {
        return Err(conflict("frozen context source bindings changed"));
    }
    Ok(())
}

/// Commit an exact, privately compiled context candidate. Its service/store
/// proof remains separate from caller JSON; no mode, queue or inbox is changed.
pub fn decide(
    envelope: &Envelope,
    reader: &impl StateReader,
    evidence: &VerifiedContextEvidence,
) -> Result<Transition, LabError> {
    validate_envelope(envelope)?;
    let policy = request(envelope)?;
    check_preconditions(envelope, reader)?;
    let context_key = key("research_context", &policy.context_id);
    require_precondition(envelope, &context_key)?;
    absent(reader, &context_key)?;
    validate_context_bindings_current(reader, &evidence.bindings)?;
    required_bindings_preconditions(envelope, &evidence.bindings)?;
    // Capture validates the policy independently. Compare every field while
    // preserving the proof's earlier genuine cutoff, not a newer recapture.
    let mut current = capture(envelope, reader)?;
    current.input_cutoff_session_version = evidence.bindings.input_cutoff_session_version;
    if current != evidence.bindings {
        return Err(conflict("compiled context bindings differ from command"));
    }
    validate_digest(&evidence.request_sha256)?;
    validate_digest(&evidence.manifest_sha256)?;
    crate::disclosure::require_disclosable(reader, &evidence.request_sha256)?;
    crate::disclosure::require_disclosable(reader, &evidence.manifest_sha256)?;
    if evidence.request_bytes == 0
        || evidence.request_bytes > MAX_REQUEST_BYTES
        || evidence.manifest_bytes == 0
        || evidence.manifest_bytes > MAX_BYTES
    {
        return Err(invalid("compiled context artifact size is invalid"));
    }
    if evidence.compiler_version.is_empty()
        || evidence.compiler_version.len() > 200
        || !evidence
            .compiler_version
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'+'))
    {
        return Err(invalid("context compiler identity is invalid"));
    }
    // These exact generated bytes can later be granted by digest under another
    // label. Carry their source permissions atomically, so an alias cannot
    // bypass a later revocation or classification of the retained originals.
    let mut dependencies: Vec<String> = evidence
        .bindings
        .scientific_head
        .iter()
        .map(|bound| bound.head.history_sha256.clone())
        .collect();
    dependencies.extend(
        evidence
            .bindings
            .record_scopes
            .iter()
            .map(|scope| scope.document_sha256.clone()),
    );
    let mut writes = crate::disclosure::derived_requirements(
        reader,
        &evidence.request_sha256,
        evidence.request_bytes,
        &evidence.bindings.grant_bindings,
        &dependencies,
    )?;
    let mut manifest_dependencies = dependencies;
    manifest_dependencies.push(evidence.request_sha256.clone());
    writes.extend(crate::disclosure::derived_requirements(
        reader,
        &evidence.manifest_sha256,
        evidence.manifest_bytes,
        &evidence.bindings.grant_bindings,
        &manifest_dependencies,
    )?);
    let id = policy.context_id.clone();
    let data = ResearchContextData {
        policy,
        bindings: evidence.bindings.clone(),
        request_sha256: evidence.request_sha256.clone(),
        request_bytes: evidence.request_bytes,
        manifest_sha256: evidence.manifest_sha256.clone(),
        manifest_bytes: evidence.manifest_bytes,
        compiler_version: evidence.compiler_version.clone(),
        status: "retained_unsent".into(),
        dispatch_authorized: false,
        delivery: "not_attempted".into(),
    };
    let entity = created("research_context", &id, to_value(data)?);
    let outcome = json!({"entity_key":entity.key,"version":entity.version,"request_sha256":evidence.request_sha256,
        "manifest_sha256":evidence.manifest_sha256,"status":"retained_unsent","dispatch_authorized":false,"delivery":"not_attempted"});
    writes.insert(0, entity);
    Ok(Transition { outcome, writes })
}
