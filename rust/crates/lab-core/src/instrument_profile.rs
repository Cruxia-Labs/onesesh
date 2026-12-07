//! Data-driven instrument profile enrollment (`onesesh.instrument-profile/1`).
//!
//! Historical sequences (`<= 1592`) keep their frozen inline validators untouched.
//! Post-1592 workloads enroll immutable `instrument_profile:<profile_id>` records
//! in the append-only ledger so new worker scripts, base-model volume manifests,
//! and GPU tiers (`L4`, `A10G`, `A100`, `local_tiny`) require zero Rust recompiles.

use crate::{
    absent, canonical_record_bytes, changed, conflict, corrupt, created, execution::ResourceClass,
    invalid, key, one, parse_stored, payload, require_precondition, required, to_value,
    validate_digest, validate_id, Entity, Envelope, LabError, StateReader, Transition,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const KIND: &str = "instrument_profile";
pub const SCHEMA: &str = "onesesh.instrument-profile/1";
pub const ENROLL: &str = "profile.enroll";
pub const RETIRE: &str = "profile.retire";

const BACKEND_KINDS: [&str; 5] = [
    "local_tiny",
    "modal_sandbox_cpu",
    "modal_sandbox_l4",
    "modal_sandbox_a10g",
    "modal_sandbox_a100",
];

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProfileStatus {
    Active,
    Retired,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileResources {
    pub milli_cpu: u64,
    pub memory_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_type: Option<String>,
    pub gpu_count: u64,
    pub timeout_seconds: u64,
    pub maximum_reservation_nano_usd: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileRetryPolicy {
    pub automatic_retries: u32,
    pub maximum_attempts: u32,
    pub network_access: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InstrumentProfileSpec {
    pub schema: String,
    pub profile_id: String,
    pub display_tag: String,
    pub backend_kind: String,
    pub resource_class: ResourceClass,
    pub image_digest: String,
    pub bundle_sha256: String,
    pub bundle_bytes: u64,
    pub launcher_sha256: String,
    pub launcher_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_path: Option<String>,
    pub resources: ProfileResources,
    pub retry_policy: ProfileRetryPolicy,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrolledInstrumentProfile {
    pub spec: InstrumentProfileSpec,
    pub profile_sha256: String,
    pub status: ProfileStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    pub spec: InstrumentProfileSpec,
    pub expected_profile_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RetireRequest {
    pub profile_id: String,
    pub reason: String,
}

pub fn is_command(command_type: &str) -> bool {
    matches!(command_type, ENROLL | RETIRE)
}

fn validate_printable_tag(value: &str, label: &str) -> Result<(), LabError> {
    if value.is_empty()
        || value.len() > 120
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.' | b':'))
    {
        return Err(invalid(label));
    }
    Ok(())
}

pub fn compute_profile_sha256(spec: &InstrumentProfileSpec) -> Result<String, LabError> {
    let value = to_value(spec)?;
    let raw = canonical_record_bytes(&value)?;
    Ok(format!("{:x}", Sha256::digest(raw)))
}

pub fn validate_spec(spec: &InstrumentProfileSpec) -> Result<String, LabError> {
    if spec.schema != SCHEMA {
        return Err(invalid("instrument profile schema must be onesesh.instrument-profile/1"));
    }
    validate_id(&spec.profile_id)?;
    validate_printable_tag(&spec.display_tag, "invalid instrument profile display_tag")?;
    if !BACKEND_KINDS.contains(&spec.backend_kind.as_str()) {
        return Err(invalid("unsupported instrument profile backend_kind"));
    }
    validate_digest(&spec.image_digest)?;
    validate_digest(&spec.bundle_sha256)?;
    validate_digest(&spec.launcher_sha256)?;
    if !(1..=64 * 1024 * 1024).contains(&spec.bundle_bytes) {
        return Err(invalid("bundle_bytes out of range"));
    }
    if !(1..=1024 * 1024).contains(&spec.launcher_bytes) {
        return Err(invalid("launcher_bytes out of range"));
    }
    if let Some(asset) = &spec.asset_manifest_sha256 {
        validate_digest(asset)?;
    }
    if let Some(mount) = &spec.mount_path {
        if !mount.starts_with('/')
            || mount.len() > 256
            || mount.contains("..")
            || !mount
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
        {
            return Err(invalid("invalid instrument profile mount_path"));
        }
    }
    if !(100..=128_000).contains(&spec.resources.milli_cpu)
        || !(128..=1_048_576).contains(&spec.resources.memory_mib)
        || !(1..=86_400).contains(&spec.resources.timeout_seconds)
        || spec.resources.maximum_reservation_nano_usd > 100_000_000_000
    {
        return Err(invalid("instrument profile resource bounds invalid"));
    }
    let expects_gpu = matches!(
        spec.backend_kind.as_str(),
        "modal_sandbox_l4" | "modal_sandbox_a10g" | "modal_sandbox_a100"
    );
    if expects_gpu {
        if spec.resource_class != ResourceClass::Gpu
            || !(1..=8).contains(&spec.resources.gpu_count)
            || !matches!(
                spec.resources.gpu_type.as_deref(),
                Some("L4" | "A10G" | "A100" | "A100-40GB" | "A100-80GB")
            )
        {
            return Err(invalid("GPU backend_kind requires matching Gpu resource_class and gpu_type"));
        }
    } else if spec.resources.gpu_count != 0 || spec.resources.gpu_type.is_some() {
        return Err(invalid("non-GPU backend_kind cannot declare GPU devices"));
    }
    if spec.backend_kind == "local_tiny" && spec.resources.maximum_reservation_nano_usd != 0 {
        return Err(invalid("local_tiny profile must declare zero external reservation"));
    }
    // Critical post-start safety invariant: zero automatic retries!
    if spec.retry_policy.automatic_retries != 0 {
        return Err(invalid("instrument profile automatic_retries must be 0"));
    }
    if !(1..=4).contains(&spec.retry_policy.maximum_attempts) {
        return Err(invalid("instrument profile maximum_attempts must be 1..=4"));
    }
    if !matches!(
        spec.retry_policy.network_access.as_str(),
        "blocked" | "loopback_only"
    ) {
        return Err(invalid("instrument profile network_access must be blocked or loopback_only"));
    }
    compute_profile_sha256(spec)
}

pub fn validate(envelope: &Envelope) -> Result<(), LabError> {
    match envelope.command_type.as_str() {
        ENROLL => {
            let req: EnrollRequest = payload(&envelope.payload)?;
            validate_digest(&req.expected_profile_sha256)?;
            let computed = validate_spec(&req.spec)?;
            if computed != req.expected_profile_sha256 {
                return Err(invalid("expected_profile_sha256 does not match canonical spec"));
            }
            let entity_key = key(KIND, &req.spec.profile_id);
            require_precondition(envelope, &entity_key)?;
            Ok(())
        }
        RETIRE => {
            let req: RetireRequest = payload(&envelope.payload)?;
            validate_id(&req.profile_id)?;
            if req.reason.is_empty() || req.reason.len() > 512 {
                return Err(invalid("retire reason must be 1..=512 UTF-8 bytes"));
            }
            let entity_key = key(KIND, &req.profile_id);
            require_precondition(envelope, &entity_key)?;
            Ok(())
        }
        _ => Err(invalid("unsupported instrument profile command")),
    }
}

pub fn read_enrolled(
    reader: &impl StateReader,
    profile_id: &str,
) -> Result<(Entity, EnrolledInstrumentProfile), LabError> {
    validate_id(profile_id)?;
    let entity = required(reader, &key(KIND, profile_id))?;
    let stored: EnrolledInstrumentProfile = parse_stored(&entity.data)?;
    if stored.spec.profile_id != profile_id {
        return Err(corrupt("stored instrument profile_id mismatch"));
    }
    let computed = validate_spec(&stored.spec).map_err(|_| corrupt("stored instrument profile invalid"))?;
    if computed != stored.profile_sha256 {
        return Err(corrupt("stored instrument profile digest mismatch"));
    }
    Ok((entity, stored))
}

pub fn require_active(
    reader: &impl StateReader,
    profile_id: &str,
) -> Result<EnrolledInstrumentProfile, LabError> {
    let (_, profile) = read_enrolled(reader, profile_id)?;
    if profile.status != ProfileStatus::Active {
        return Err(conflict("instrument profile is retired"));
    }
    Ok(profile)
}

pub fn decide(envelope: &Envelope, reader: &impl StateReader) -> Result<Transition, LabError> {
    validate(envelope)?;
    match envelope.command_type.as_str() {
        ENROLL => {
            let req: EnrollRequest = payload(&envelope.payload)?;
            let profile_sha256 = validate_spec(&req.spec)?;
            let entity_key = key(KIND, &req.spec.profile_id);
            absent(reader, &entity_key)?;
            let profile_id = req.spec.profile_id.clone();
            let data = EnrolledInstrumentProfile {
                spec: req.spec,
                profile_sha256,
                status: ProfileStatus::Active,
            };
            Ok(one(created(KIND, &profile_id, to_value(data)?)))
        }
        RETIRE => {
            let req: RetireRequest = payload(&envelope.payload)?;
            let (entity, mut data) = read_enrolled(reader, &req.profile_id)?;
            require_precondition(envelope, &entity.key)?;
            if data.status != ProfileStatus::Active {
                return Err(conflict("instrument profile is already retired"));
            }
            data.status = ProfileStatus::Retired;
            Ok(one(changed(entity, to_value(data)?)?))
        }
        _ => Err(invalid("unsupported instrument profile command")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MapState(BTreeMap<String, Entity>);
    impl StateReader for MapState {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.0.get(key).cloned())
        }
    }

    fn sample_l4_spec() -> InstrumentProfileSpec {
        InstrumentProfileSpec {
            schema: SCHEMA.into(),
            profile_id: "catechism-qwen25-7b-l4-v1".into(),
            display_tag: "catechism-qwen25-7b-l4/1".into(),
            backend_kind: "modal_sandbox_l4".into(),
            resource_class: ResourceClass::Gpu,
            image_digest: "8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d".into(),
            bundle_sha256: "919816a0c9b92eea44985396fde768b394a984a9e6036e60947d1730dc200ae9".into(),
            bundle_bytes: 1339935,
            launcher_sha256: "379248a4fc05b3d607535ca54b096a93d9550739c3ac9c4c8fb444446c4f55e5".into(),
            launcher_bytes: 6351,
            asset_manifest_sha256: Some(
                "fc5fb2306a7c47ee454a8d308af31da633b2182db59d87702bbaeb7211922da0".into(),
            ),
            mount_path: Some("/model-source/qwen".into()),
            resources: ProfileResources {
                milli_cpu: 4000,
                memory_mib: 32768,
                gpu_type: Some("L4".into()),
                gpu_count: 1,
                timeout_seconds: 900,
                maximum_reservation_nano_usd: 500_000_000,
            },
            retry_policy: ProfileRetryPolicy {
                automatic_retries: 0,
                maximum_attempts: 1,
                network_access: "blocked".into(),
            },
        }
    }

    #[test]
    fn enroll_active_lookup_and_retire_roundtrip_without_mutation() {
        let mut state = MapState::default();
        let spec = sample_l4_spec();
        let digest = compute_profile_sha256(&spec).unwrap();
        let env = Envelope {
            schema_version: 2,
            command_id: "enroll-qwen-l4".into(),
            expected_head: None,
            preconditions: BTreeMap::from([(
                "instrument_profile:catechism-qwen25-7b-l4-v1".into(),
                0,
            )]),
            command_type: ENROLL.into(),
            payload: json!({
                "spec": spec,
                "expected_profile_sha256": digest,
            }),
        };
        let tx = crate::decide(&env, &state).unwrap();
        assert_eq!(tx.writes.len(), 1);
        state
            .0
            .insert(tx.writes[0].key.clone(), tx.writes[0].clone());

        let active = require_active(&state, "catechism-qwen25-7b-l4-v1").unwrap();
        assert_eq!(active.profile_sha256, digest);
        assert_eq!(active.spec.display_tag, "catechism-qwen25-7b-l4/1");

        // Duplicate enrollment must fail with Conflict
        assert!(matches!(
            crate::decide(&env, &state),
            Err(LabError::Conflict(_))
        ));

        // Retire transitions Active -> Retired
        let retire_env = Envelope {
            schema_version: 2,
            command_id: "retire-qwen-l4".into(),
            expected_head: None,
            preconditions: BTreeMap::from([(
                "instrument_profile:catechism-qwen25-7b-l4-v1".into(),
                1,
            )]),
            command_type: RETIRE.into(),
            payload: json!({
                "profile_id": "catechism-qwen25-7b-l4-v1",
                "reason": "superseded by v2 worker bundle",
            }),
        };
        let tx2 = crate::decide(&retire_env, &state).unwrap();
        state
            .0
            .insert(tx2.writes[0].key.clone(), tx2.writes[0].clone());
        assert!(matches!(
            require_active(&state, "catechism-qwen25-7b-l4-v1"),
            Err(LabError::Conflict(_))
        ));
    }

    #[test]
    fn non_zero_automatic_retries_or_unblocked_network_is_rejected() {
        let mut bad_retry = sample_l4_spec();
        bad_retry.retry_policy.automatic_retries = 1;
        assert!(validate_spec(&bad_retry).is_err());

        let mut bad_net = sample_l4_spec();
        bad_net.retry_policy.network_access = "public_internet".into();
        assert!(validate_spec(&bad_net).is_err());
    }
}
