//! Closed scientific transitions. Evidence is a trusted in-process input, never
//! a field in a command envelope. The service/store must construct it from
//! privately retained bytes and real scientific verification. This module does
//! not authenticate files, perform science, authorize external work, or settle
//! obligations. Historical replay must reconstruct evidence from owned bytes.

use super::*;

pub const MAX_GRANTS: usize = 64;
pub const MAX_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
pub const PROFILE: &str = "native_explicit_v1";
pub const SEMANTICS_VERSION: &str = "sagrada-lab.native-explicit.v1+native-canon2";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenesisBinding {
    pub history_sha256: String,
    pub history_bytes: u64,
    pub state_hash: String,
    pub full_state_sha256: String,
    pub semantics_version: String,
    pub profile: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObjectBinding {
    pub artifact_sha256: String,
    pub size_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RequestBinding {
    pub history_sha256: String,
    pub request_sha256: String,
    pub semantics_version: String,
    pub profile: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChangeBinding {
    pub input_history_sha256: String,
    pub input_request_sha256: String,
    pub candidate_sha256: String,
    pub verification_report_sha256: String,
    pub result_history_sha256: String,
    pub result_history_bytes: u64,
    pub state_hash: String,
    pub full_state_sha256: String,
    pub semantics_version: String,
    pub profile: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(
    tag = "kind",
    content = "binding",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Evidence {
    Genesis(GenesisBinding),
    Object(ObjectBinding),
    Request(RequestBinding),
    Change(ChangeBinding),
    None,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantBinding {
    pub grant_id: String,
    pub artifact_sha256: String,
    pub version: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantData {
    pub grant_id: String,
    pub investigation_id: String,
    pub artifact_sha256: String,
    pub active: bool,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_disclosure: Option<bool>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HeadData {
    pub investigation_id: String,
    pub history_sha256: String,
    pub history_bytes: u64,
    pub state_hash: String,
    pub full_state_sha256: String,
    pub semantics_version: String,
    pub profile: String,
    pub grant_bindings: Vec<GrantBinding>,
    pub candidate_sha256: Option<String>,
    pub verification_report_sha256: Option<String>,
    pub last_preparation_id: Option<String>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PreparationStatus {
    Admitted,
    Activated,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparationData {
    pub preparation_id: String,
    pub investigation_id: String,
    pub head_version: u64,
    pub history_sha256: String,
    pub request_sha256: String,
    pub semantics_version: String,
    pub profile: String,
    pub grant_bindings: Vec<GrantBinding>,
    pub accepted_plan_sha256: String,
    pub status: PreparationStatus,
    pub candidate_sha256: Option<String>,
    pub verification_report_sha256: Option<String>,
    pub result_history_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Initialize {
    investigation_id: String,
    history_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    grant_id: String,
    investigation_id: String,
    artifact_sha256: String,
    active: bool,
    #[serde(default)]
    provider_disclosure: Option<bool>,
    #[serde(default)]
    source_grant_ids: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Admit {
    preparation_id: String,
    investigation_id: String,
    request_sha256: String,
    grant_ids: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Activate {
    preparation_id: String,
    candidate_sha256: String,
}
enum Command {
    Initialize(Initialize),
    Grant(Grant),
    Admit(Admit),
    Activate(Activate),
}

pub fn is_command(command_type: &str) -> bool {
    matches!(
        command_type,
        "science.initialize" | "science.grant" | "science.admit" | "science.activate"
    )
}

fn parse(envelope: &Envelope) -> Result<Command, LabError> {
    Ok(match envelope.command_type.as_str() {
        "science.initialize" => {
            let p: Initialize = payload(&envelope.payload)?;
            validate_id(&p.investigation_id)?;
            validate_digest(&p.history_sha256)?;
            Command::Initialize(p)
        }
        "science.grant" => {
            let p: Grant = payload(&envelope.payload)?;
            if envelope.payload.get("provider_disclosure").is_some()
                && (p.provider_disclosure != Some(false) || !p.active) {
                return Err(invalid("explicit disclosure choice must be false on an active grant"));
            }
            validate_id(&p.grant_id)?;
            validate_id(&p.investigation_id)?;
            validate_digest(&p.artifact_sha256)?;
            if !p.source_grant_ids.is_empty() {
                if !p.active || p.source_grant_ids.len() > MAX_GRANTS
                    || p.source_grant_ids.windows(2).any(|pair| pair[0] >= pair[1])
                {
                    return Err(invalid("derived grant sources must be sorted, unique and bounded"));
                }
                for source in &p.source_grant_ids {
                    validate_id(source)?;
                    if source == &p.grant_id {
                        return Err(invalid("derived grant cannot name itself as a source"));
                    }
                    require_precondition(envelope, &key("scientific_grant", source))?;
                }
            }
            Command::Grant(p)
        }
        "science.admit" => {
            let p: Admit = payload(&envelope.payload)?;
            validate_id(&p.preparation_id)?;
            validate_id(&p.investigation_id)?;
            validate_digest(&p.request_sha256)?;
            if p.grant_ids.is_empty() || p.grant_ids.len() > MAX_GRANTS {
                return Err(invalid("scientific admission requires 1..64 grant IDs"));
            }
            let mut seen = BTreeSet::new();
            for id in &p.grant_ids {
                validate_id(id)?;
                if !seen.insert(id) {
                    return Err(invalid("scientific grant IDs must be unique"));
                }
            }
            Command::Admit(p)
        }
        "science.activate" => {
            let p: Activate = payload(&envelope.payload)?;
            validate_id(&p.preparation_id)?;
            validate_digest(&p.candidate_sha256)?;
            Command::Activate(p)
        }
        _ => return Err(invalid("unsupported scientific command type")),
    })
}

/// Validate only the closed payload; the outer envelope validator calls this.
pub fn validate(envelope: &Envelope) -> Result<(), LabError> {
    parse(envelope).map(|_| ())
}

fn qualified_profile(semantics: &str, profile: &str) -> Result<(), LabError> {
    if semantics != SEMANTICS_VERSION || profile != PROFILE {
        return Err(invalid("unsupported scientific semantics or profile"));
    }
    Ok(())
}
fn digest_set(values: &[&str]) -> Result<(), LabError> {
    for value in values {
        validate_digest(value)?;
    }
    Ok(())
}
fn validate_bindings(bindings: &[GrantBinding]) -> Result<(), LabError> {
    if bindings.len() > MAX_GRANTS {
        return Err(invalid("inherited scientific grants exceed 64"));
    }
    let mut previous: Option<&str> = None;
    for binding in bindings {
        validate_id(&binding.grant_id)?;
        validate_digest(&binding.artifact_sha256)?;
        if binding.version == 0
            || binding.version > i64::MAX as u64
            || previous.is_some_and(|p| p >= binding.grant_id.as_str())
        {
            return Err(invalid(
                "scientific grant bindings must be sorted, unique and versioned",
            ));
        }
        previous = Some(&binding.grant_id);
    }
    Ok(())
}
fn checked_stored(result: Result<(), LabError>) -> Result<(), LabError> {
    result.map_err(|_| corrupt("stored scientific data is inconsistent"))
}
fn optional_digest(value: &Option<String>) -> Result<(), LabError> {
    if let Some(value) = value {
        validate_digest(value)?;
    }
    Ok(())
}

pub fn scientific_grant(
    reader: &impl StateReader,
    id: &str,
) -> Result<(Entity, GrantData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("scientific_grant", id))?;
    let data: GrantData = parse_stored(&entity.data)?;
    checked_stored((|| {
        validate_id(&data.investigation_id)?;
        validate_digest(&data.artifact_sha256)?;
        if data.grant_id != id || data.size_bytes > MAX_ARTIFACT_BYTES || data.provider_disclosure == Some(true) {
            return Err(invalid("grant identity or size is invalid"));
        }
        Ok(())
    })())?;
    Ok((entity, data))
}

fn current_bindings(
    reader: &impl StateReader,
    investigation_id: &str,
    bindings: &[GrantBinding],
) -> Result<(), LabError> {
    for binding in bindings {
        let (entity, data) = scientific_grant(reader, &binding.grant_id)?;
        crate::provider::require_not_private(reader, &data.artifact_sha256)?;
        if !data.active
            || data.investigation_id != investigation_id
            || data.artifact_sha256 != binding.artifact_sha256
            || entity.version != binding.version
        {
            return Err(conflict("scientific grant was revoked or changed"));
        }
    }
    Ok(())
}

/// Read the accepted head only while every inherited grant remains exactly
/// current. Regranting an artifact does not silently refresh an old binding.
pub fn current_scientific_head(
    reader: &impl StateReader,
    investigation_id: &str,
) -> Result<(Entity, HeadData), LabError> {
    validate_id(investigation_id)?;
    let entity = required(reader, &key("scientific_head", investigation_id))?;
    let data: HeadData = parse_stored(&entity.data)?;
    crate::provider::require_not_private(reader, &data.history_sha256)?;
    validate_head_data(investigation_id, &data)?;
    current_bindings(reader, investigation_id, &data.grant_bindings)?;
    Ok((entity, data))
}

/// Validate retained head metadata independently of whether it is still active.
/// This checks shape only; scientific bytes and provenance are verified by the
/// owning store, and access requires separate current-grant checks.
pub fn validate_head_data(investigation_id: &str, data: &HeadData) -> Result<(), LabError> {
    checked_stored((|| {
        if data.investigation_id != investigation_id {
            return Err(invalid("head identity differs"));
        }
        digest_set(&[
            &data.history_sha256,
            &data.state_hash,
            &data.full_state_sha256,
        ])?;
        qualified_profile(&data.semantics_version, &data.profile)?;
        if data.history_bytes == 0 || data.history_bytes > MAX_ARTIFACT_BYTES {
            return Err(invalid("scientific history size is invalid"));
        }
        validate_bindings(&data.grant_bindings)?;
        optional_digest(&data.candidate_sha256)?;
        optional_digest(&data.verification_report_sha256)?;
        if let Some(id) = &data.last_preparation_id {
            validate_id(id)?;
        }
        let initialized = data.candidate_sha256.is_none()
            && data.verification_report_sha256.is_none()
            && data.last_preparation_id.is_none()
            && data.grant_bindings.is_empty();
        let activated = data.candidate_sha256.is_some()
            && data.verification_report_sha256.is_some()
            && data.last_preparation_id.is_some()
            && !data.grant_bindings.is_empty();
        if !initialized && !activated {
            return Err(invalid("head activation fields are incomplete"));
        }
        Ok(())
    })())?;
    Ok(())
}

pub fn scientific_preparation(
    reader: &impl StateReader,
    id: &str,
) -> Result<(Entity, PreparationData), LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("scientific_preparation", id))?;
    let data: PreparationData = parse_stored(&entity.data)?;
    checked_stored((|| {
        validate_id(&data.investigation_id)?;
        if data.preparation_id != id
            || data.head_version == 0
            || data.head_version > i64::MAX as u64
        {
            return Err(invalid("preparation identity or version differs"));
        }
        digest_set(&[
            &data.history_sha256,
            &data.request_sha256,
            &data.accepted_plan_sha256,
        ])?;
        qualified_profile(&data.semantics_version, &data.profile)?;
        validate_bindings(&data.grant_bindings)?;
        if !data
            .grant_bindings
            .iter()
            .any(|b| b.artifact_sha256 == data.request_sha256)
        {
            return Err(invalid("preparation request has no grant"));
        }
        optional_digest(&data.candidate_sha256)?;
        optional_digest(&data.verification_report_sha256)?;
        optional_digest(&data.result_history_sha256)?;
        let absent = data.candidate_sha256.is_none()
            && data.verification_report_sha256.is_none()
            && data.result_history_sha256.is_none();
        let present = data.candidate_sha256.is_some()
            && data.verification_report_sha256.is_some()
            && data.result_history_sha256.is_some();
        if (data.status == PreparationStatus::Admitted && !absent)
            || (data.status == PreparationStatus::Activated && !present)
        {
            return Err(invalid("preparation activation fields are incomplete"));
        }
        Ok(())
    })())?;
    Ok((entity, data))
}

fn check_preconditions(envelope: &Envelope, reader: &impl StateReader) -> Result<(), LabError> {
    for (entity_key, expected) in &envelope.preconditions {
        let actual = read(reader, entity_key)?.map(|e| e.version).unwrap_or(0);
        if actual != *expected {
            return Err(conflict("entity-version precondition failed"));
        }
    }
    Ok(())
}

/// Pure scientific transition. `evidence` is supplied exclusively by the
/// trusted artifact-verifying store path, never deserialized from caller JSON.
/// The store owns idempotent receipt replay before calling this function.
pub fn decide(
    envelope: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    validate_envelope(envelope)?;
    let command = parse(envelope)?;
    check_preconditions(envelope, reader)?;
    match command {
        Command::Initialize(p) => {
            crate::provider::require_not_private(reader, &p.history_sha256)?;
            let Evidence::Genesis(e) = evidence else {
                return Err(invalid("verified genesis evidence required"));
            };
            digest_set(&[&e.history_sha256, &e.state_hash, &e.full_state_sha256])?;
            qualified_profile(&e.semantics_version, &e.profile)?;
            if e.history_bytes == 0 || e.history_bytes > MAX_ARTIFACT_BYTES {
                return Err(invalid("scientific history size is invalid"));
            }
            if e.history_sha256 != p.history_sha256 {
                return Err(conflict("genesis artifact differs from command"));
            }
            investigation(reader, &p.investigation_id)?;
            let head_key = key("scientific_head", &p.investigation_id);
            require_precondition(envelope, &head_key)?;
            absent(reader, &head_key)?;
            let data = HeadData {
                investigation_id: p.investigation_id.clone(),
                history_sha256: e.history_sha256.clone(),
                history_bytes: e.history_bytes,
                state_hash: e.state_hash.clone(),
                full_state_sha256: e.full_state_sha256.clone(),
                semantics_version: e.semantics_version.clone(),
                profile: e.profile.clone(),
                grant_bindings: vec![],
                candidate_sha256: None,
                verification_report_sha256: None,
                last_preparation_id: None,
            };
            Ok(one(created(
                "scientific_head",
                &p.investigation_id,
                to_value(data)?,
            )))
        }
        Command::Grant(p) => {
            investigation(reader, &p.investigation_id)?;
            let grant_key = key("scientific_grant", &p.grant_id);
            require_precondition(envelope, &grant_key)?;
            let existing = read(reader, &grant_key)?;
            let old = if existing.is_some() {
                Some(scientific_grant(reader, &p.grant_id)?)
            } else {
                None
            };
            if let Some((_, data)) = &old {
                if data.investigation_id != p.investigation_id
                    || data.artifact_sha256 != p.artifact_sha256
                {
                    return Err(conflict("scientific grant identity is immutable"));
                }
            }
            let size_bytes = if p.active {
                crate::provider::require_not_private(reader, &p.artifact_sha256)?;
                let Evidence::Object(e) = evidence else {
                    return Err(invalid("owned object evidence required for granting"));
                };
                validate_digest(&e.artifact_sha256)?;
                if e.artifact_sha256 != p.artifact_sha256 || e.size_bytes > MAX_ARTIFACT_BYTES {
                    return Err(conflict("owned object does not match grant"));
                }
                if old
                    .as_ref()
                    .is_some_and(|(_, data)| data.size_bytes != e.size_bytes)
                {
                    return Err(conflict("owned object size changed"));
                }
                e.size_bytes
            } else {
                if !matches!(evidence, Evidence::None) {
                    return Err(invalid("revocation must not require artifact verification"));
                }
                old.as_ref()
                    .ok_or_else(|| {
                        LabError::NotFound("cannot revoke an absent scientific grant".into())
                    })?
                    .1
                    .size_bytes
            };
            let mut requirements = Vec::new();
            let local_only = p.provider_disclosure == Some(false)
                || old.as_ref().is_some_and(|(_, data)| data.provider_disclosure == Some(false));
            let preparation = if p.grant_id.starts_with("cx-selected-item-") {
                read(reader, &key("codex_item_preparation", &p.grant_id))?
            } else { None };
            if let Some(preparation) = preparation {
                if !local_only || preparation.data["investigation_id"] != p.investigation_id
                    || preparation.data["artifact_sha256"] != p.artifact_sha256
                    || preparation.data["size_bytes"] != size_bytes {
                    return Err(conflict("scientific grant differs from the selected item preparation"));
                }
            } else if p.active && !old.as_ref().is_some_and(|(_, data)| data.provider_disclosure == Some(false))
                && crate::disclosure::requires_selected_grant(reader, &p.artifact_sha256)? {
                return Err(conflict("this owner-selected source needs its own scoped preparation"));
            }
            if !p.source_grant_ids.is_empty() {
                if old.is_some() {
                    return Err(conflict("bind derived sources when creating a grant"));
                }
                let mut bindings = Vec::with_capacity(p.source_grant_ids.len());
                for id in &p.source_grant_ids {
                    let (entity, grant) = scientific_grant(reader, id)?;
                    if grant.investigation_id != p.investigation_id {
                        return Err(conflict("derived grant source belongs to another investigation"));
                    }
                    bindings.push(GrantBinding {
                        grant_id: id.clone(), artifact_sha256: grant.artifact_sha256, version: entity.version,
                    });
                }
                requirements = if local_only {
                    crate::disclosure::local_derived_requirements(reader, &p.artifact_sha256, size_bytes, &bindings)?
                } else {
                    crate::disclosure::derived_requirements(reader, &p.artifact_sha256, size_bytes, &bindings, &[])?
                };
            }
            if local_only && p.active {
                requirements.extend(crate::disclosure::restrict_owner_selected(reader, &p.artifact_sha256, size_bytes)?);
            }
            let data = GrantData {
                grant_id: p.grant_id.clone(),
                investigation_id: p.investigation_id,
                artifact_sha256: p.artifact_sha256,
                active: p.active,
                size_bytes,
                provider_disclosure: local_only.then_some(false),
            };
            let entity = match old {
                Some((entity, _)) => changed(entity, to_value(data)?)?,
                None => created("scientific_grant", &p.grant_id, to_value(data)?),
            };
            let mut transition = one(entity);
            transition.writes.append(&mut requirements);
            Ok(transition)
        }
        Command::Admit(p) => {
            crate::provider::require_not_private(reader, &p.request_sha256)?;
            let Evidence::Request(e) = evidence else {
                return Err(invalid("verified request evidence required"));
            };
            digest_set(&[&e.history_sha256, &e.request_sha256])?;
            qualified_profile(&e.semantics_version, &e.profile)?;
            execution_gate(reader, &p.investigation_id)?;
            let (_, investigation_data) = investigation(reader, &p.investigation_id)?;
            let (head_entity, head) = current_scientific_head(reader, &p.investigation_id)?;
            require_precondition(envelope, &head_entity.key)?;
            let preparation_key = key("scientific_preparation", &p.preparation_id);
            require_precondition(envelope, &preparation_key)?;
            absent(reader, &preparation_key)?;
            if e.history_sha256 != head.history_sha256
                || e.request_sha256 != p.request_sha256
                || e.semantics_version != head.semantics_version
                || e.profile != head.profile
            {
                return Err(conflict(
                    "scientific request does not bind the current head",
                ));
            }
            let mut bindings: BTreeMap<String, GrantBinding> = head
                .grant_bindings
                .into_iter()
                .map(|b| (b.grant_id.clone(), b))
                .collect();
            for id in &p.grant_ids {
                let (entity, data) = scientific_grant(reader, id)?;
                crate::provider::require_not_private(reader, &data.artifact_sha256)?;
                if !data.active || data.investigation_id != p.investigation_id {
                    return Err(conflict(
                        "scientific grant is not active for this investigation",
                    ));
                }
                bindings.insert(
                    id.clone(),
                    GrantBinding {
                        grant_id: id.clone(),
                        artifact_sha256: data.artifact_sha256,
                        version: entity.version,
                    },
                );
            }
            let grant_bindings: Vec<_> = bindings.into_values().collect();
            validate_bindings(&grant_bindings)?;
            for binding in &grant_bindings {
                require_precondition(envelope, &key("scientific_grant", &binding.grant_id))?;
            }
            if !grant_bindings
                .iter()
                .any(|b| b.artifact_sha256 == p.request_sha256)
            {
                return Err(conflict(
                    "scientific request itself requires an active exact grant",
                ));
            }
            let data = PreparationData {
                preparation_id: p.preparation_id.clone(),
                investigation_id: p.investigation_id,
                head_version: head_entity.version,
                history_sha256: e.history_sha256.clone(),
                request_sha256: e.request_sha256.clone(),
                semantics_version: e.semantics_version.clone(),
                profile: e.profile.clone(),
                grant_bindings,
                accepted_plan_sha256: investigation_data
                    .accepted_plan_sha256
                    .ok_or_else(|| conflict("accepted plan missing"))?,
                status: PreparationStatus::Admitted,
                candidate_sha256: None,
                verification_report_sha256: None,
                result_history_sha256: None,
            };
            let entity = created("scientific_preparation", &p.preparation_id, to_value(data)?);
            Ok(Transition {
                outcome: json!({"entity_key":entity.key,"version":entity.version,"status":"admitted","activated":false,"external_dispatch_authorized":false}),
                writes: vec![entity],
            })
        }
        Command::Activate(p) => {
            crate::provider::require_not_private(reader, &p.candidate_sha256)?;
            let Evidence::Change(e) = evidence else {
                return Err(invalid("privately verified change evidence required"));
            };
            digest_set(&[
                &e.input_history_sha256,
                &e.input_request_sha256,
                &e.candidate_sha256,
                &e.verification_report_sha256,
                &e.result_history_sha256,
                &e.state_hash,
                &e.full_state_sha256,
            ])?;
            crate::provider::require_not_private(reader, &e.result_history_sha256)?;
            crate::provider::require_not_private(reader, &e.verification_report_sha256)?;
            qualified_profile(&e.semantics_version, &e.profile)?;
            let (preparation_entity, mut preparation) =
                scientific_preparation(reader, &p.preparation_id)?;
            if e.result_history_bytes == 0 || e.result_history_bytes > MAX_ARTIFACT_BYTES {
                return Err(invalid("scientific result history size is invalid"));
            }
            require_precondition(envelope, &preparation_entity.key)?;
            if preparation.status != PreparationStatus::Admitted {
                return Err(conflict("scientific preparation already activated"));
            }
            let (head_entity, head) =
                current_scientific_head(reader, &preparation.investigation_id)?;
            let (_, investigation_data) = investigation(reader, &preparation.investigation_id)?;
            if investigation_data.accepted_plan_sha256.as_deref()
                != Some(&preparation.accepted_plan_sha256)
            {
                return Err(conflict("accepted scientific plan changed"));
            }
            if head_entity.version != preparation.head_version
                || head.history_sha256 != preparation.history_sha256
                || head.semantics_version != preparation.semantics_version
                || head.profile != preparation.profile
            {
                return Err(conflict("prepared scientific source head changed"));
            }
            current_bindings(
                reader,
                &preparation.investigation_id,
                &preparation.grant_bindings,
            )?;
            if e.input_history_sha256 != preparation.history_sha256
                || e.input_request_sha256 != preparation.request_sha256
                || e.candidate_sha256 != p.candidate_sha256
                || e.semantics_version != preparation.semantics_version
                || e.profile != preparation.profile
            {
                return Err(conflict(
                    "verified scientific change differs from admitted inputs",
                ));
            }
            let new_head = HeadData {
                investigation_id: preparation.investigation_id.clone(),
                history_sha256: e.result_history_sha256.clone(),
                history_bytes: e.result_history_bytes,
                state_hash: e.state_hash.clone(),
                full_state_sha256: e.full_state_sha256.clone(),
                semantics_version: e.semantics_version.clone(),
                profile: e.profile.clone(),
                grant_bindings: preparation.grant_bindings.clone(),
                candidate_sha256: Some(e.candidate_sha256.clone()),
                verification_report_sha256: Some(e.verification_report_sha256.clone()),
                last_preparation_id: Some(p.preparation_id),
            };
            preparation.status = PreparationStatus::Activated;
            preparation.candidate_sha256 = Some(e.candidate_sha256.clone());
            preparation.verification_report_sha256 = Some(e.verification_report_sha256.clone());
            preparation.result_history_sha256 = Some(e.result_history_sha256.clone());
            let head_entity = changed(head_entity, to_value(new_head)?)?;
            let preparation_entity = changed(preparation_entity, to_value(preparation)?)?;
            Ok(Transition {
                outcome: json!({"entity_key":head_entity.key,"version":head_entity.version,"preparation_key":preparation_entity.key,
                "preparation_version":preparation_entity.version,"candidate_sha256":e.candidate_sha256,"verification_report_sha256":e.verification_report_sha256,
                "result_history_sha256":e.result_history_sha256,"activated":true,"external_dispatch_authorized":false}),
                writes: vec![head_entity, preparation_entity],
            })
        }
    }
}
