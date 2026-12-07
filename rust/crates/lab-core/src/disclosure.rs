//! Monotonic denial of provider disclosure for known typed checkpoint inputs,
//! accepted model payloads and restricted local outputs.
//! This is separate from private provider custody: numerical workers/model
//! verification may still need these bytes. Absence of a marker grants nothing.
use crate::{
    execution::{LocalCollectionBinding, LocalOutcome},
    *,
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RestrictedArtifact {
    pub artifact_sha256: String,
    pub size_bytes: u64,
    pub classification: String,
}

const LOCAL_OUTPUT: &str = "restricted_local_output_v1";
const TINY_CHECKPOINT_INPUT: &str = "restricted_tiny_checkpoint_input_v1";
const ACCEPTED_CHECKPOINT: &str = "restricted_accepted_checkpoint_v1";
const OWNER_SELECTED: &str = "owner_selected_local_evidence_v1";

fn known_classification(classification: &str) -> bool {
    matches!(
        classification,
        LOCAL_OUTPUT | TINY_CHECKPOINT_INPUT | ACCEPTED_CHECKPOINT | OWNER_SELECTED
    )
}

/// A checkpoint or restricted numerical output always takes precedence over an
/// owner-readable classification. Other qualified classifications remain first-wins.
/// Every later qualifying command remains independently visible in the event
/// history; this indexed marker answers only whether disclosure is forbidden.
fn restrictions(
    reader: &impl StateReader,
    candidates: impl IntoIterator<Item = RestrictedArtifact>,
) -> Result<Vec<Entity>, LabError> {
    let mut pending: BTreeMap<String, (u64, RestrictedArtifact)> = BTreeMap::new();
    for data in candidates {
        validate_digest(&data.artifact_sha256)?;
        if data.size_bytes > execution::MAX_OBJECT_BYTES
            || !known_classification(&data.classification)
        {
            return Err(invalid("unsupported typed disclosure restriction"));
        }
        let key = format!("provider_restricted_artifact:{}", data.artifact_sha256);
        let mut version = 1;
        if let Some(prior) = reader.entity(&key)? {
            let previous: RestrictedArtifact = serde_json::from_value(prior.data)
                .map_err(|_| corrupt("restricted artifact marker is invalid"))?;
            if prior.key != key
                || prior.kind != "provider_restricted_artifact"
                || !(prior.version == 1 || (prior.version == 2 && previous.classification != OWNER_SELECTED))
                || previous.artifact_sha256 != data.artifact_sha256
                || previous.size_bytes != data.size_bytes
                || !known_classification(&previous.classification)
            {
                return Err(conflict(
                    "restricted artifact identity or classification differs",
                ));
            }
            if previous.classification != OWNER_SELECTED || data.classification == OWNER_SELECTED {
                continue;
            }
            version = 2;
        }
        if let Some((_, previous)) = pending.get(&key) {
            if previous.size_bytes != data.size_bytes {
                return Err(conflict("restricted artifact aliases disagree on size"));
            }
            if previous.classification != OWNER_SELECTED || data.classification == OWNER_SELECTED {
                continue;
            }
        }
        pending.insert(key, (version, data));
    }
    pending
        .into_values()
        .map(|(version, data)| {
            Ok(Entity {
                key: format!("provider_restricted_artifact:{}", data.artifact_sha256),
                version,
                kind: "provider_restricted_artifact".into(),
                data: serde_json::to_value(data)
                    .map_err(|_| corrupt("restricted artifact encoding"))?,
            })
        })
        .collect()
}

/// Requirements are keyed by exact derived bytes, never by a grant alias. They
/// only accumulate: publishing an identical document cannot refresh or remove
/// the source permissions under which its content was derived.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct SourceGrantRequirement {
    pub investigation_id: String,
    pub grant_id: String,
    pub version: u64,
    pub artifact_sha256: String,
    pub size_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DerivedArtifactRequirements {
    pub schema_version: u32,
    pub artifact_sha256: String,
    pub size_bytes: u64,
    pub grant_requirements: Vec<SourceGrantRequirement>,
    pub artifact_dependencies: Vec<String>,
}
const MAX_DERIVED_NODES: usize = 1024;
const MAX_DERIVED_EDGES: usize = 4096;
const MAX_REQUIREMENTS_PER_ARTIFACT: usize = 256;

fn derived(entity: &Entity, digest: &str) -> Result<DerivedArtifactRequirements, LabError> {
    let data: DerivedArtifactRequirements = serde_json::from_value(entity.data.clone())
        .map_err(|_| corrupt("derived artifact requirements are invalid"))?;
    if entity.key != format!("derived_artifact_requirements:{digest}")
        || entity.kind != "derived_artifact_requirements"
        || entity.version == 0
        || data.schema_version != 1
        || data.artifact_sha256 != digest
        || data.size_bytes > execution::MAX_OBJECT_BYTES
        || data.grant_requirements.len() > MAX_REQUIREMENTS_PER_ARTIFACT
        || data.artifact_dependencies.len() > MAX_REQUIREMENTS_PER_ARTIFACT
        || !data.grant_requirements.windows(2).all(|p| p[0] < p[1])
        || !data.artifact_dependencies.windows(2).all(|p| p[0] < p[1])
    {
        return Err(corrupt(
            "derived artifact requirement identity or bounds differ",
        ));
    }
    validate_digest(digest)?;
    for grant in &data.grant_requirements {
        validate_id(&grant.investigation_id)?;
        validate_id(&grant.grant_id)?;
        validate_digest(&grant.artifact_sha256)?;
        if grant.version == 0
            || grant.version > i64::MAX as u64
            || grant.size_bytes > execution::MAX_OBJECT_BYTES
        {
            return Err(corrupt("derived source grant bounds differ"));
        }
    }
    for dependency in &data.artifact_dependencies {
        validate_digest(dependency)?;
    }
    Ok(data)
}

/// Capture presence *and absence* of every security/index/grant entity reached
/// from known source bytes. This is metadata only: revoked or missing grants
/// remain capturable so reassessment does not need source-content access.
/// Callers compare this exact snapshot again at commit, independently of any
/// caller-supplied precondition keys.
pub fn capture_requirements(
    reader: &impl StateReader,
    roots: impl IntoIterator<Item = String>,
) -> Result<BTreeMap<String, Option<Entity>>, LabError> {
    let mut pending: BTreeSet<String> = roots.into_iter().collect();
    let mut seen = BTreeSet::new();
    let mut captured = BTreeMap::new();
    let mut edges = 0usize;
    while let Some(digest) = pending.pop_first() {
        if !seen.insert(digest.clone()) {
            continue;
        }
        validate_digest(&digest)?;
        if seen.len() > MAX_DERIVED_NODES {
            return Err(conflict("derived source traversal bound exceeded"));
        }
        for kind in [
            "private_artifact",
            "private_archive",
            "provider_restricted_artifact",
        ] {
            let key = format!("{kind}:{digest}");
            captured.insert(key.clone(), reader.entity(&key)?);
        }
        let key = format!("derived_artifact_requirements:{digest}");
        let index = reader.entity(&key)?;
        if let Some(entity) = &index {
            let data = derived(entity, &digest)?;
            edges = edges
                .checked_add(data.grant_requirements.len() + data.artifact_dependencies.len())
                .ok_or_else(|| conflict("derived source traversal overflow"))?;
            if edges > MAX_DERIVED_EDGES {
                return Err(conflict("derived source traversal bound exceeded"));
            }
            for grant in data.grant_requirements {
                let key = format!("scientific_grant:{}", grant.grant_id);
                captured.insert(key.clone(), reader.entity(&key)?);
                pending.insert(grant.artifact_sha256);
            }
            pending.extend(data.artifact_dependencies);
        }
        captured.insert(key, index);
    }
    Ok(captured)
}

pub fn require_disclosable(reader: &impl StateReader, digest: &str) -> Result<(), LabError> {
    check_source_permissions(reader, digest, Access::Provider)
}

/// An owner-selected source remains scoped to a live episode grant, including
/// after numerical qualification promotes the original restriction.
pub fn require_unscoped_owner_read(reader: &impl StateReader, digest: &str) -> Result<(), LabError> {
    validate_digest(digest)?;
    crate::provider::require_not_private(reader, digest)?;
    if let Some(marker) = reader.entity(&key("provider_restricted_artifact", digest))? {
        if marker.version != 1 || marker.data["classification"] == OWNER_SELECTED {
            return Err(conflict("owner-selected artifact requires a scoped evidence grant"));
        }
    }
    if reader.entity(&key("derived_artifact_requirements", digest))?.is_some() {
        require_disclosable(reader, digest)?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access { Provider, OwnerSelected, Numerical }

pub(crate) fn requires_selected_grant(reader: &impl StateReader, digest: &str) -> Result<bool, LabError> {
    Ok(reader.entity(&key("provider_restricted_artifact", digest))?
        .is_some_and(|marker| marker.data["classification"] == OWNER_SELECTED || marker.version == 2))
}

pub(crate) fn require_granted_evidence(reader: &impl StateReader, grant: &science::GrantData) -> Result<(), LabError> {
    if grant.provider_disclosure != Some(false) {
        return require_disclosable(reader, &grant.artifact_sha256);
    }
    let marker = required(reader, &key("provider_restricted_artifact", &grant.artifact_sha256))?;
    if marker.data["classification"] != OWNER_SELECTED || marker.data["size_bytes"] != grant.size_bytes {
        return Err(conflict("owner-selected artifact has incompatible disclosure classification"));
    }
    check_source_permissions(reader, &grant.artifact_sha256, Access::OwnerSelected)
}

pub(crate) fn restrict_owner_selected(reader: &impl StateReader, digest: &str, size_bytes: u64) -> Result<Vec<Entity>, LabError> {
    check_source_permissions(reader, digest, Access::OwnerSelected)?;
    restrictions(reader, [RestrictedArtifact {
        artifact_sha256: digest.into(), size_bytes, classification: OWNER_SELECTED.into()
    }])
}

/// Scientific grants can authorize numerical use of bytes that may not be sent to
/// a provider. Private custody and the exact inherited grant versions still apply.
pub(crate) fn require_execution_sources(
    reader: &impl StateReader,
    digest: &str,
    resource: execution::ResourceClass,
) -> Result<(), LabError> {
    if resource == execution::ResourceClass::Investigator && requires_selected_grant(reader, digest)? {
        return Err(conflict("owner-selected evidence cannot enter a model execution"));
    }
    if reader.entity(&format!("derived_artifact_requirements:{digest}"))?.is_some() {
        let access = if resource == execution::ResourceClass::Investigator { Access::Provider } else { Access::Numerical };
        check_source_permissions(reader, digest, access)?;
    }
    Ok(())
}

fn check_source_permissions(
    reader: &impl StateReader,
    digest: &str,
    access: Access,
) -> Result<(), LabError> {
    let captured = capture_requirements(reader, [digest.to_owned()])?;
    // Every index is visited once, but every grant requirement is checked.
    // Self-document grants and cycles therefore cannot suppress a restriction.
    for (key, entity) in &captured {
        if (key.starts_with("private_artifact:") || key.starts_with("private_archive:"))
            && entity.is_some()
        {
            crate::provider::require_not_private(reader, key.split_once(':').unwrap().1)?;
        }
        if key.starts_with("provider_restricted_artifact:") {
            if let Some(marker) = entity {
                if access == Access::Provider {
                    return Err(conflict("known restricted artifact cannot enter provider context"));
                }
                if access == Access::OwnerSelected && !(marker.kind == "provider_restricted_artifact"
                    && marker.key == *key && marker.version == 1 && marker.data["classification"] == OWNER_SELECTED
                    && marker.data["artifact_sha256"] == key.split_once(':').unwrap().1) {
                    return Err(conflict("restricted artifact cannot be read as selected episode evidence"));
                }
            }
        }
        if let Some(entity) = entity
            .as_ref()
            .filter(|_| key.starts_with("derived_artifact_requirements:"))
        {
            let digest = key.split_once(':').unwrap().1;
            for bound in derived(entity, digest)?.grant_requirements {
                let (entity, grant) = science::scientific_grant(reader, &bound.grant_id)?;
                if !grant.active
                    || entity.version != bound.version
                    || grant.investigation_id != bound.investigation_id
                    || grant.artifact_sha256 != bound.artifact_sha256
                    || grant.size_bytes != bound.size_bytes
                {
                    return Err(conflict("derived artifact source grant revoked or changed"));
                }
            }
        }
    }
    Ok(())
}

/// Only qualified producer code calls this helper; the command cannot supply an
/// arbitrary exposure graph. Exact source grants and qualified dependency hashes
/// are derived by that producer and committed with the derived artifact record.
/// This returns writes; it never changes storage or grants permission itself.
pub fn derived_requirements(
    reader: &impl StateReader,
    digest: &str,
    size_bytes: u64,
    bindings: &[science::GrantBinding],
    dependencies: &[String],
) -> Result<Vec<Entity>, LabError> {
    derived_requirements_for(reader, digest, size_bytes, bindings, dependencies, Access::Provider)
}

pub(crate) fn local_derived_requirements(reader: &impl StateReader, digest: &str, size_bytes: u64,
    bindings: &[science::GrantBinding]) -> Result<Vec<Entity>, LabError> {
    derived_requirements_for(reader, digest, size_bytes, bindings, &[], Access::OwnerSelected)
}

fn derived_requirements_for(reader: &impl StateReader, digest: &str, size_bytes: u64,
    bindings: &[science::GrantBinding], dependencies: &[String], access: Access) -> Result<Vec<Entity>, LabError> {
    validate_digest(digest)?;
    if size_bytes > execution::MAX_OBJECT_BYTES {
        return Err(invalid("derived artifact byte bound exceeded"));
    }
    check_source_permissions(reader, digest, access)?;
    let key = format!("derived_artifact_requirements:{digest}");
    let previous = reader.entity(&key)?;
    let mut data = if let Some(entity) = &previous {
        let old = derived(entity, digest)?;
        if old.size_bytes != size_bytes {
            return Err(conflict("derived alias size differs"));
        }
        old
    } else {
        DerivedArtifactRequirements {
            schema_version: 1,
            artifact_sha256: digest.into(),
            size_bytes,
            grant_requirements: vec![],
            artifact_dependencies: vec![],
        }
    };
    let original = data.clone();
    let mut grants: BTreeSet<_> = data.grant_requirements.into_iter().collect();
    for binding in bindings {
        let (entity, grant) = science::scientific_grant(reader, &binding.grant_id)?;
        if !grant.active
            || entity.version != binding.version
            || grant.artifact_sha256 != binding.artifact_sha256
        {
            return Err(conflict("derived source grant revoked or changed"));
        }
        if access == Access::OwnerSelected {
            require_granted_evidence(reader, &grant)?;
        } else {
            require_disclosable(reader, &grant.artifact_sha256)?;
        }
        grants.insert(SourceGrantRequirement {
            investigation_id: grant.investigation_id,
            grant_id: binding.grant_id.clone(),
            version: entity.version,
            artifact_sha256: grant.artifact_sha256,
            size_bytes: grant.size_bytes,
        });
    }
    let mut hashes: BTreeSet<_> = data.artifact_dependencies.into_iter().collect();
    for dependency in dependencies {
        check_source_permissions(reader, dependency, access)?;
        hashes.insert(dependency.clone());
    }
    data.grant_requirements = grants.into_iter().collect();
    data.artifact_dependencies = hashes.into_iter().collect();
    let version = previous.as_ref().map_or(Ok(1), |e| {
        e.version
            .checked_add(1)
            .ok_or_else(|| conflict("derived requirement version overflow"))
    })?;
    let entity = Entity {
        key,
        version,
        kind: "derived_artifact_requirements".into(),
        data: serde_json::to_value(&data).map_err(|_| corrupt("derived requirement encoding"))?,
    };
    derived(&entity, digest)?;
    // Validate the prospective graph too: the newly inserted edge may close a
    // cycle or exceed the bound even when every old root was individually valid.
    struct Proposed<'a, R> {
        base: &'a R,
        entity: &'a Entity,
    }
    impl<R: StateReader> StateReader for Proposed<'_, R> {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            if key == self.entity.key {
                Ok(Some(self.entity.clone()))
            } else {
                self.base.entity(key)
            }
        }
    }
    check_source_permissions(
        &Proposed {
            base: reader,
            entity: &entity,
        },
        digest, access,
    )?;
    if previous.is_some() && data == original {
        Ok(vec![])
    } else {
        Ok(vec![entity])
    }
}

/// Restriction never authorizes other slots. Allowed result delivery additionally
/// requires a qualified producer, operation, exact collection and current grants.
pub fn local_restrictions(
    reader: &impl StateReader,
    binding: &LocalCollectionBinding,
) -> Result<Vec<Entity>, LabError> {
    let mut candidates = Vec::new();
    for output in &binding.outputs {
        let restricted = binding.outcome != LocalOutcome::Completed
            || output.slot == "adapter_result"
            || output.slot.starts_with("checkpoint")
            || output.slot.starts_with("confirmation")
            || output.slot.starts_with("private_");
        if !restricted {
            continue;
        }
        candidates.push(RestrictedArtifact {
            artifact_sha256: output.artifact_sha256.clone(),
            size_bytes: output.size_bytes,
            classification: LOCAL_OUTPUT.into(),
        });
    }
    restrictions(reader, candidates)
}
/// Typed checkpoint/private slots are restricted as soon as remote custody is
/// committed, before any model/scientific acceptance. This grants no other slot.
pub fn tiny_output_restrictions(
    reader: &impl StateReader,
    outputs: &[execution::OutputBinding],
) -> Result<Vec<Entity>, LabError> {
    restrictions(
        reader,
        outputs
            .iter()
            .filter(|o| {
                o.slot == "adapter_result"
                    || o.slot.starts_with("checkpoint")
                    || o.slot.starts_with("confirmation")
                    || o.slot.starts_with("private_")
            })
            .map(|o| RestrictedArtifact {
                artifact_sha256: o.artifact_sha256.clone(),
                size_bytes: o.size_bytes,
                classification: LOCAL_OUTPUT.into(),
            }),
    )
}

/// Called only for a Store-verified tiny execution. Role/bytes/grant identity
/// establish this narrow classification; names on later grants cannot undo it.
/// Numerical grants deliberately remain usable for loading and computation.
pub fn tiny_input_restrictions(
    reader: &impl StateReader,
    instrument: &tiny::TinyInstrument,
    bindings: &[science::GrantBinding],
) -> Result<Vec<Entity>, LabError> {
    tiny::validate_grants(instrument, bindings)?;
    let mut candidates = Vec::new();
    for input in &instrument.inputs {
        if !matches!(input.role.as_str(), "checkpoint" | "parent_checkpoint") {
            continue;
        }
        let captured = bindings
            .iter()
            .find(|bound| bound.grant_id == input.grant_id)
            .ok_or_else(|| invalid("typed checkpoint input lacks exact captured grant"))?;
        if let Some((entity, grant)) = crate::tiny_input_grant::get(reader, &input.grant_id)? {
            if !grant.active || grant.input != *input || entity.version != captured.version {
                return Err(conflict("archived checkpoint grant changed"));
            }
            let marker = required(reader, &key("private_archive", &input.artifact_sha256))?;
            if marker.kind != "private_archive"
                || marker.version != 1
                || marker.data["classification"] != "legacy_private_archive_v1"
                || marker.data["sha256"] != input.artifact_sha256
                || marker.data["bytes"].as_u64() != Some(input.size_bytes)
            {
                return Err(conflict("archived checkpoint classification changed"));
            }
            // The archive is already unconditionally excluded from disclosure.
            continue;
        }
        let (entity, grant) = science::scientific_grant(reader, &input.grant_id)?;
        if !grant.active
            || entity.version != captured.version
            || grant.artifact_sha256 != input.artifact_sha256
            || grant.size_bytes != input.size_bytes
        {
            return Err(conflict("typed checkpoint grant identity or size changed"));
        }
        candidates.push(RestrictedArtifact {
            artifact_sha256: input.artifact_sha256.clone(),
            size_bytes: input.size_bytes,
            classification: TINY_CHECKPOINT_INPUT.into(),
        });
    }
    restrictions(reader, candidates)
}

/// The supplied model must already be derived by the fixed structural checker;
/// this transition adds no model approval, source grant or scientific claim.
pub fn accepted_model_restrictions(
    reader: &impl StateReader,
    model: &models::AcceptedModelData,
) -> Result<Vec<Entity>, LabError> {
    models::validate_accepted(model)?;
    restrictions(
        reader,
        [RestrictedArtifact {
            artifact_sha256: model.checkpoint.sha256.clone(),
            size_bytes: model.checkpoint.size_bytes,
            classification: ACCEPTED_CHECKPOINT.into(),
        }],
    )
}
