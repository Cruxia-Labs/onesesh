//! Numerical custody for an exact Tiny input selected by an execution grant.
//! The public artifact and investigator routes do not use this resolver.

use lab_artifacts::ArchiveStore;
use lab_core::{science::GrantBinding, tiny::TinyInput, LabError, StateReader};

pub(crate) fn read_archived_input(
    reader: &impl StateReader,
    archives: &ArchiveStore,
    input: &TinyInput,
    grant: &GrantBinding,
) -> Result<Vec<u8>, LabError> {
    let refuse = || LabError::Invalid("private Tiny input binding differs".into());
    if input.grant_id != grant.grant_id
        || input.artifact_sha256 != grant.artifact_sha256
        || grant.version == 0
        || !matches!(
            input.role.as_str(),
            "parent_checkpoint" | "parent_manifest" | "training_data"
        )
    {
        return Err(refuse());
    }
    lab_core::validate_digest(&input.artifact_sha256)?;
    let key = format!("private_archive:{}", input.artifact_sha256);
    let marker = reader.entity(&key)?.ok_or_else(refuse)?;
    if marker.key != key
        || marker.kind != "private_archive"
        || marker.version != 1
        || marker.data["classification"] != "legacy_private_archive_v1"
        || marker.data["sha256"] != input.artifact_sha256
        || marker.data["bytes"].as_u64() != Some(input.size_bytes)
    {
        return Err(refuse());
    }
    let raw = archives.read(&input.artifact_sha256).map_err(crate::storage)?;
    if raw.len() as u64 != input.size_bytes {
        return Err(refuse());
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lab_core::Entity;
    use serde_json::json;

    struct Marker(Entity);
    impl StateReader for Marker {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            Ok((self.0.key == key).then(|| self.0.clone()))
        }
    }

    #[test]
    fn exact_archive_bytes_are_worker_only_and_wrong_bindings_fail() {
        let dir = tempfile::tempdir().unwrap();
        let archives = ArchiveStore::create(&dir.path().canonicalize().unwrap().join("archive")).unwrap();
        let body = b"generated fixture";
        let hash = archives.put(body).unwrap().sha256;
        let marker = Marker(Entity {
            key: format!("private_archive:{hash}"),
            kind: "private_archive".into(),
            version: 1,
            data: json!({"sha256":hash,"bytes":body.len(),"classification":"legacy_private_archive_v1"}),
        });
        let mut input = TinyInput {
            role: "parent_checkpoint".into(),
            artifact_sha256: hash.clone(),
            size_bytes: body.len() as u64,
            grant_id: "fixture-grant".into(),
        };
        let mut grant = GrantBinding {
            grant_id: input.grant_id.clone(),
            artifact_sha256: hash.clone(),
            version: 1,
        };
        assert_eq!(read_archived_input(&marker, &archives, &input, &grant).unwrap(), body);
        assert!(lab_core::provider::require_not_private(&marker, &hash).is_err());
        grant.version = 0;
        assert!(read_archived_input(&marker, &archives, &input, &grant).is_err());
        grant.version = 1;
        input.size_bytes += 1;
        assert!(read_archived_input(&marker, &archives, &input, &grant).is_err());
        input.size_bytes -= 1;
        input.role = "confirmation_data".into();
        assert!(read_archived_input(&marker, &archives, &input, &grant).is_err());
    }
}
