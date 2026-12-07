//! Administrative custody of failed startup originals. This records bytes and
//! their classification only; it confers no source, execution or funding proof.
use super::*;

pub const COMMAND: &str = "startup_failure.retain";
pub const PROFILE: &str = "systemd_startup_failure_private_custody_v1";
pub const MAX_PARTS: usize = 16;
pub const MAX_PART_BYTES: u64 = 14 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
pub const PRIVATE_CLASS: &str = "legacy_private_archive_v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArchiveReference {
    pub sha256: String,
    pub size_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PartReference {
    pub name: String,
    pub sha256: String,
    pub size_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub profile: String,
    pub generation: String,
    pub observed_head: String,
    pub observed_sequence: u64,
    pub archive_guard_sha256: String,
    pub stage: String,
    pub parts: Vec<PartReference>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RetainedData {
    pub manifest: ArchiveReference,
    pub document: Manifest,
}
/// The Store supplies this only after exact private publication and verification.
/// Deserializing a request is deliberately not a way to obtain Store admission.
pub struct Evidence {
    pub retained: RetainedData,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    manifest_sha256: String,
}

pub fn is_command(kind: &str) -> bool { kind == COMMAND }
pub fn allowed_name(name: &str) -> bool {
    matches!(name,
        "selector-original" | "control-sandbox-runtime" |
        "control-sandbox-sidecar-config" | "control-sandbox-enrollment" |
        "control-sandbox-allocation" | "control-sandbox-definition" |
        "daemon-manager" | "sidecar-manager" | "failed-manager" |
        "identity-exchange" | "inspection-failure" | "source-original" |
        "identity-original" | "startup-originals-manifest" |
        "attachment-failure" | "startup-failure")
}
pub fn allowed_stage(stage: &str) -> bool {
    matches!(stage,
        "activation_preflight" | "selector" | "administrative_selection" |
        "input_capture" | "administrative_command" | "inspection" |
        "tls_expectations" | "tls_config" | "tls_key" | "tls_custody" |
        "tls_listener" | "tls_preparation" | "tls_attachment" |
        "remaining_inputs" | "administrative_handoff" | "main_cancelled" |
        "main_enrollment" | "main_ingress" | "main_adapter" | "main_router" |
        "main_listener")
}
pub fn validate_manifest(document: &Manifest) -> Result<(), LabError> {
    if document.schema_version != 1 || document.profile != PROFILE
        || !allowed_stage(&document.stage) || document.parts.len() > MAX_PARTS
        || document.observed_sequence > i64::MAX as u64 {
        return Err(invalid("invalid startup custody manifest"));
    }
    validate_id(&document.generation)?;
    validate_digest(&document.observed_head)?;
    validate_digest(&document.archive_guard_sha256)?;
    let mut previous: Option<&str> = None;
    let mut total = 0u64;
    for part in &document.parts {
        if !allowed_name(&part.name) || previous.is_some_and(|p| p >= part.name.as_str())
            || part.size_bytes == 0 || part.size_bytes > MAX_PART_BYTES {
            return Err(invalid("invalid startup custody part"));
        }
        validate_digest(&part.sha256)?;
        total = total.checked_add(part.size_bytes)
            .ok_or_else(|| invalid("startup custody size overflow"))?;
        if total > MAX_TOTAL_BYTES { return Err(invalid("startup custody total exceeds bound")); }
        previous = Some(&part.name);
    }
    Ok(())
}
pub fn validate(command: &Envelope) -> Result<(), LabError> {
    if !is_command(&command.command_type) { return Err(invalid("wrong startup custody command")); }
    let request: Request = payload(&command.payload)?;
    validate_digest(&request.manifest_sha256)
}
pub fn manifest_sha256(command: &Envelope) -> Result<String, LabError> {
    validate(command)?;
    Ok(payload::<Request>(&command.payload)?.manifest_sha256)
}
pub fn archive_references(retained: &RetainedData) -> Result<BTreeMap<String, u64>, LabError> {
    validate_manifest(&retained.document)?;
    validate_digest(&retained.manifest.sha256)?;
    if retained.manifest.size_bytes == 0 || retained.manifest.size_bytes > MAX_MANIFEST_BYTES {
        return Err(invalid("invalid startup custody manifest size"));
    }
    let mut references = BTreeMap::new();
    references.insert(retained.manifest.sha256.clone(), retained.manifest.size_bytes);
    for part in &retained.document.parts {
        if references.insert(part.sha256.clone(), part.size_bytes)
            .is_some_and(|old| old != part.size_bytes) {
            return Err(invalid("startup custody hash size collision"));
        }
    }
    Ok(references)
}
pub fn precondition_keys(retained: &RetainedData) -> Result<BTreeSet<String>, LabError> {
    let mut keys: BTreeSet<_> = archive_references(retained)?.keys()
        .map(|sha| format!("private_archive:{sha}")).collect();
    keys.insert(format!("startup_failure:{}", retained.manifest.sha256));
    Ok(keys)
}
pub fn decide(command: &Envelope, reader: &impl StateReader, evidence: &Evidence)
    -> Result<Transition, LabError> {
    validate(command)?;
    let retained = &evidence.retained;
    let bytes = canonical_record_bytes(&serde_json::to_value(&retained.document)
        .map_err(|_| invalid("startup custody encoding failed"))?)?;
    // The persistence layer joins this digest to actual private bytes. The
    // reducer independently checks the versioned metadata and exact command.
    if bytes.len() as u64 != retained.manifest.size_bytes
        || format!("{:x}", Sha256::digest(&bytes)) != retained.manifest.sha256
        || manifest_sha256(command)? != retained.manifest.sha256
        || command.preconditions.keys().cloned().collect::<BTreeSet<_>>()
            != precondition_keys(retained)? {
        return Err(invalid("startup custody bindings differ"));
    }
    for (key, expected) in &command.preconditions {
        if reader.entity(key)?.map_or(0, |e| e.version) != *expected {
            return Err(conflict("startup custody version changed"));
        }
    }
    let key = format!("startup_failure:{}", retained.manifest.sha256);
    if reader.entity(&key)?.is_some() { return Err(conflict("startup custody already exists")); }
    let mut writes = Vec::new();
    for (sha256, size_bytes) in archive_references(retained)? {
        let archive_key = format!("private_archive:{sha256}");
        let data = serde_json::to_value(crate::handoff::PrivateArchiveData {
            sha256, bytes: size_bytes, classification: PRIVATE_CLASS.into(),
        }).map_err(|_| invalid("startup custody encoding failed"))?;
        if let Some(existing) = reader.entity(&archive_key)? {
            if existing.key != archive_key || existing.kind != "private_archive"
                || existing.version != 1 || existing.data != data {
                return Err(conflict("startup custody archive classification differs"));
            }
        } else {
            writes.push(Entity { key: archive_key, kind: "private_archive".into(), version: 1, data });
        }
    }
    writes.push(Entity { key: key.clone(), kind: "startup_failure".into(), version: 1,
        data: serde_json::to_value(retained).map_err(|_| invalid("startup custody encoding failed"))? });
    Ok(Transition { writes, outcome: json!({"entity_key":key,"version":1,
        "manifest_sha256":retained.manifest.sha256,"stage":retained.document.stage,
        "retained_parts":retained.document.parts.len(),"startup_complete":false}) })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Memory(BTreeMap<String, Entity>);
    impl StateReader for Memory {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> { Ok(self.0.get(key).cloned()) }
    }
    fn fixture() -> (Envelope, Evidence) {
        let document = Manifest { schema_version: 1, profile: PROFILE.into(), generation: "fixture".into(),
            observed_head: "1".repeat(64), observed_sequence: 0,
            archive_guard_sha256: "2".repeat(64), stage: "main_ingress".into(),
            parts: vec![PartReference { name: "identity-original".into(), sha256: "3".repeat(64), size_bytes: 32 }] };
        let bytes = canonical_record_bytes(&serde_json::to_value(&document).unwrap()).unwrap();
        let retained = RetainedData { manifest: ArchiveReference { sha256: format!("{:x}", Sha256::digest(&bytes)),
            size_bytes: bytes.len() as u64 }, document };
        let command = Envelope { schema_version: 2, command_id: "fixture-custody".into(), expected_head: None,
            preconditions: precondition_keys(&retained).unwrap().into_iter().map(|key| (key, 0)).collect(),
            command_type: COMMAND.into(), payload: json!({"manifest_sha256":retained.manifest.sha256}) };
        (command, Evidence { retained })
    }
    #[test]
    fn metadata_transition_is_closed_and_contains_only_private_administrative_custody() {
        let (command, evidence) = fixture();
        validate_envelope(&command).unwrap();
        assert!(crate::decide(&command, &Memory::default()).is_err());
        let transition = decide(&command, &Memory::default(), &evidence).unwrap();
        assert_eq!(transition.writes.len(), 3);
        assert!(transition.writes.iter().all(|e| matches!(e.kind.as_str(), "private_archive" | "startup_failure")));
        assert_eq!(transition.outcome["startup_complete"], false);
        let mut changed = fixture().1;
        changed.retained.document.stage = "caller-selected-action".into();
        assert!(decide(&command, &Memory::default(), &changed).is_err());
        let mut changed = fixture().1;
        changed.retained.manifest.sha256 = "4".repeat(64);
        assert!(decide(&command, &Memory::default(), &changed).is_err());
        let mut changed = command.clone();
        changed.payload["accepted"] = json!(true);
        assert!(validate_envelope(&changed).is_err());
        let duplicate = br#"{"manifest_sha256":"one","manifest_sha256":"two"}"#;
        assert!(decode_record_json(duplicate).is_err());
    }
    #[test]
    fn existing_archive_classification_is_reused_exactly_and_conflicts_are_refused() {
        let (mut command, evidence) = fixture();
        let first = decide(&command, &Memory::default(), &evidence).unwrap();
        let archive = first.writes.iter().find(|e| e.kind == "private_archive").unwrap().clone();
        let mut state = Memory::default();
        state.0.insert(archive.key.clone(), archive.clone());
        command.preconditions.insert(archive.key.clone(), 1);
        let transition = decide(&command, &state, &evidence).unwrap();
        assert_eq!(transition.writes.len(), 2);
        state.0.get_mut(&archive.key).unwrap().data["classification"] = json!("public");
        assert!(decide(&command, &state, &evidence).is_err());
        let mut stale = command.clone();
        stale.preconditions.insert(archive.key, 0);
        assert!(decide(&stale, &state, &evidence).is_err());
    }
}
