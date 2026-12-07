//! Investigation-owned permission to use one archived Tiny input in computation.

use crate::*;

pub const COMMAND: &str = "tiny.input_grant";
pub const KIND: &str = "tiny_input_grant";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub grant_id: String,
    pub investigation_id: String,
    pub instrument_sha256: String,
    pub input: tiny::TinyInput,
    pub active: bool,
}

pub(crate) fn request(envelope: &Envelope) -> Result<Grant, LabError> {
    let grant: Grant = payload(&envelope.payload)?;
    validate_id(&grant.grant_id)?;
    validate_id(&grant.investigation_id)?;
    validate_digest(&grant.instrument_sha256)?;
    validate_digest(&grant.input.artifact_sha256)?;
    if grant.input.grant_id != grant.grant_id
        || !matches!(grant.input.role.as_str(), "parent_checkpoint" | "parent_manifest" | "training_data")
        || !(1..=16 * 1024 * 1024).contains(&grant.input.size_bytes)
    {
        return Err(invalid("Tiny archive grant input differs"));
    }
    Ok(grant)
}

/// Read the distinct grant record used by the execution scope machinery.
pub fn get(reader: &impl StateReader, id: &str) -> Result<Option<(Entity, Grant)>, LabError> {
    let Some(entity) = read(reader, &key(KIND, id))? else {
        return Ok(None);
    };
    let grant: Grant = parse_stored(&entity.data)?;
    if entity.kind != KIND || grant.grant_id != id || grant.input.grant_id != id {
        return Err(corrupt("invalid Tiny archive grant record"));
    }
    Ok(Some((entity, grant)))
}

/// Select a current computation-only grant at the same state snapshot as admission.
pub fn current(
    reader: &impl StateReader,
    investigation_id: &str,
    instrument_sha256: &str,
    input: &tiny::TinyInput,
) -> Result<Option<science::GrantBinding>, LabError> {
    let Some((entity, grant)) = get(reader, &input.grant_id)? else {
        return Ok(None);
    };
    if entity.kind != KIND
        || !grant.active
        || grant.investigation_id != investigation_id
        || grant.instrument_sha256 != instrument_sha256
        || grant.grant_id != input.grant_id
        || grant.input != *input
    {
        return Err(conflict("Tiny archive grant revoked or changed"));
    }
    Ok(Some(science::GrantBinding {
        grant_id: grant.grant_id,
        artifact_sha256: grant.input.artifact_sha256,
        version: entity.version,
    }))
}

pub(crate) fn decide(
    envelope: &Envelope,
    reader: &impl StateReader,
    grant: Grant,
) -> Result<Transition, LabError> {
    let (owner, _) = investigation(reader, &grant.investigation_id)?;
    let grant_key = key(KIND, &grant.grant_id);
    require_precondition(envelope, &owner.key)?;
    require_precondition(envelope, &grant_key)?;
    if grant.active {
        let marker = required(reader, &key("private_archive", &grant.input.artifact_sha256))?;
        require_precondition(envelope, &marker.key)?;
        if marker.kind != "private_archive"
            || marker.version != 1
            || marker.data["classification"] != "legacy_private_archive_v1"
            || marker.data["sha256"] != grant.input.artifact_sha256
            || marker.data["bytes"].as_u64() != Some(grant.input.size_bytes)
        {
            return Err(conflict("Tiny archive marker differs"));
        }
    }
    let existing = read(reader, &grant_key)?;
    if let Some(entity) = &existing {
        let mut prior: Grant = parse_stored(&entity.data)?;
        prior.active = grant.active;
        if entity.kind != KIND || prior != grant {
            return Err(conflict("Tiny archive grant identity is immutable"));
        }
    } else if !grant.active {
        return Err(conflict("Tiny archive grant is absent"));
    }
    let data = to_value(&grant)?;
    let entity = match existing {
        Some(entity) => changed(entity, data)?,
        None => created(KIND, &grant.grant_id, data),
    };
    Ok(one(entity))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Reader(BTreeMap<String, Entity>);
    impl StateReader for Reader {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.0.get(key).cloned())
        }
    }

    #[test]
    fn private_grant_requires_exact_archive_and_cannot_change_its_owner() {
        let hash = "a".repeat(64);
        let archive = format!("private_archive:{hash}");
        let owner = |id: &str| created("investigation", id, json!({
            "investigation_id": id, "session_id":"session",
            "question":"Fixture", "mode":"exploration", "accepted_plan_sha256":null
        }));
        let mut reader = Reader([
            ("investigation:study".into(), owner("study")),
            ("investigation:other".into(), owner("other")),
            (archive.clone(), created("private_archive", &hash, json!({
                "sha256":hash,"bytes":42,"classification":"legacy_private_archive_v1"
            }))),
        ].into());
        let mut command = Envelope {
            schema_version: 2, command_id: "grant".into(), command_type: COMMAND.into(),
            expected_head: None,
            payload: json!({
                "grant_id":"input","investigation_id":"study","instrument_sha256":"b".repeat(64),
                "active":true,"input":{"grant_id":"input","artifact_sha256":hash,"role":"parent_checkpoint","size_bytes":42}
            }),
            preconditions: [("investigation:study".into(),1), ("tiny_input_grant:input".into(),0), (archive,1)].into(),
        };
        let wire = canonical_record_bytes(&to_value(&command).unwrap()).unwrap();
        assert_eq!(decode_envelope(&wire).unwrap(), command);
        let grant = request(&command).unwrap();
        let result = decide(&command, &reader, grant.clone()).unwrap();
        let row = result.writes.into_iter().next().unwrap();
        reader.0.insert(row.key.clone(), row);
        assert!(current(&reader, "study", &grant.instrument_sha256, &grant.input).unwrap().is_some());
        let binding = current(&reader, "study", &grant.instrument_sha256, &grant.input)
            .unwrap().unwrap();
        let instrument = tiny::TinyInstrument {
            schema_version: 1, profile: tiny::PROFILE.into(),
            adapter_release_sha256: activation::POLICY_TRAIN.into(),
            timeout_seconds: 60, inputs: vec![grant.input.clone()], outputs: vec![tiny::TinyOutput { slot: "adapter_result".into(), maximum_bytes: 1024, required_on_success: true }],
        };
        assert!(disclosure::tiny_input_restrictions(&reader, &instrument, &[binding.clone()])
            .unwrap().is_empty());
        let marker = reader.0.remove(&key("private_archive", &hash)).unwrap();
        assert!(disclosure::tiny_input_restrictions(&reader, &instrument, &[binding]).is_err());
        reader.0.insert(marker.key.clone(), marker);
        assert!(current(&reader, "other", &grant.instrument_sha256, &grant.input).is_err());
        assert!(current(&reader, "study", &"c".repeat(64), &grant.input).is_err());
        command.preconditions.insert("tiny_input_grant:input".into(), 1);
        command.preconditions.insert("investigation:other".into(), 1);
        let mut changed = grant.clone();
        changed.investigation_id = "other".into();
        assert!(decide(&command, &reader, changed).is_err());
        let mut revoked = grant;
        revoked.active = false;
        let result = decide(&command, &reader, revoked.clone()).unwrap();
        assert_eq!(result.writes[0].data["active"], false);
        let row = result.writes.into_iter().next().unwrap();
        reader.0.insert(row.key.clone(), row);
        assert!(current(&reader, "study", &revoked.instrument_sha256, &revoked.input).is_err());
    }
}
