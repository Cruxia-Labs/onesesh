//! Identity and frozen transport for one supervised ORDER numerical turn.
use crate::{canonical_record_bytes, validate_digest, validate_id, Envelope, LabError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const REQUEST_SCHEMA: &str = "catechism-order-numerical-request/1";
pub const MANIFEST: &str = "fc5fb2306a7c47ee454a8d308af31da633b2182db59d87702bbaeb7211922da0";
pub const FILE_ROWS: &str = "fac279fb5347cae0215669df1d5224b97a709d90393e24e85f3a7ac803bdaac4";

pub fn sha(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}
pub fn digest(value: &Value) -> Result<String, LabError> {
    Ok(sha(&canonical_record_bytes(value)?))
}
pub fn require(ok: bool, message: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Conflict(message.into()))
    }
}
pub fn id(kind: &str, parts: &[&str]) -> Result<String, LabError> {
    let mut fields = vec!["catechism-codex/1", kind];
    fields.extend(parts);
    Ok(format!("cx-{kind}-{}", digest(&json!(fields))?))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub schema: String,
    pub generation: String,
    pub session_id: String,
    pub investigation_id: String,
    pub item_id: String,
    pub phase: String,
    pub scope_id: String,
    pub scope_sha256: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub plan_sha256: String,
    pub request_sha256: String,
    pub request_bytes: u64,
    pub workspace_id: String,
    pub workspace_name: String,
    pub app_id: String,
    pub image_id: String,
    pub image_manifest_sha256: String,
    pub volume_id: String,
    pub mount_path: String,
    pub launcher_sha256: String,
    pub launcher_bytes: u64,
    pub bundle_sha256: String,
    pub bundle_bytes: u64,
    pub milli_cpu: u64,
    pub memory_mib: u64,
    pub sandbox_timeout_seconds: u64,
    pub maximum_nano_usd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
}

impl Selection {
    pub fn validate(&self) -> Result<(), LabError> {
        for value in [&self.generation, &self.session_id, &self.investigation_id] {
            validate_id(value)?;
        }
        for hash in [&self.scope_sha256, &self.plan_sha256, &self.request_sha256] {
            validate_digest(hash)?;
        }
        let enrolled_mode = match &self.profile_id {
            Some(pid) => {
                validate_id(pid)?;
                self.schema == "catechism-order-enrolled-selection/1"
            }
            None => self.schema == "catechism-order-modal-selection/1",
        };
        require(
            enrolled_mode
                && matches!(self.phase.as_str(), "initial" | "revision")
                && self.item_id
                    == id(
                        "order-turn",
                        &[
                            &self.generation,
                            &self.session_id,
                            &self.investigation_id,
                            &self.plan_sha256,
                            &self.phase,
                        ],
                    )?
                && self.scope_id == id("order-scope", &[&self.item_id])?
                && self.execution_id == id("order-execution", &[&self.item_id])?
                && self.attempt_id == id("order-attempt", &[&self.item_id])?
                && self.worker_id == id("order-worker", &[&self.item_id])?,
            "Different ORDER turn or physical ownership",
        )?;
        if self.profile_id.is_some() {
            for hash in [
                &self.image_manifest_sha256,
                &self.launcher_sha256,
                &self.bundle_sha256,
            ] {
                validate_digest(hash)?;
            }
            return require(
                crate::operator_identity::is_valid_prefixed_modal_id(&self.workspace_id, "ac-")
                    && crate::operator_identity::is_valid_profile_name(&self.workspace_name)
                    && crate::operator_identity::is_valid_prefixed_modal_id(&self.app_id, "ap-")
                    && crate::operator_identity::is_valid_prefixed_modal_id(&self.image_id, "im-")
                    && crate::operator_identity::is_valid_prefixed_modal_id(&self.volume_id, "vo-")
                    && self.mount_path.starts_with('/')
                    && (1..=2097152).contains(&self.request_bytes)
                    && self.launcher_bytes > 0
                    && self.bundle_bytes > 0
                    && self.milli_cpu >= 100
                    && self.memory_mib >= 128
                    && (1..=86400).contains(&self.sandbox_timeout_seconds)
                    && self.maximum_nano_usd <= 100_000_000_000,
                "Different ORDER enrolled sender release, target or resource limits",
            );
        }
        require(
            crate::operator_identity::is_valid_prefixed_modal_id(&self.workspace_id, "ac-")
                && crate::operator_identity::is_valid_profile_name(&self.workspace_name)
                && crate::operator_identity::is_valid_prefixed_modal_id(&self.app_id, "ap-")
                && self.image_id == "im-zeAJkAAdoEOMkx3M56Pc0j"
                && self.image_manifest_sha256
                    == "8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d"
                && self.launcher_sha256
                    == "379248a4fc05b3d607535ca54b096a93d9550739c3ac9c4c8fb444446c4f55e5"
                && self.launcher_bytes == 6351
                && self.bundle_sha256
                    == "919816a0c9b92eea44985396fde768b394a984a9e6036e60947d1730dc200ae9"
                && self.bundle_bytes == 1339935
                && self.mount_path == "/model-source/qwen"
                && self.volume_id.len() == 25
                && self.volume_id.starts_with("vo-")
                && self.volume_id.as_bytes()[3..]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric())
                && (1..=2097152).contains(&self.request_bytes)
                && (
                    self.milli_cpu,
                    self.memory_mib,
                    self.sandbox_timeout_seconds,
                    self.maximum_nano_usd,
                ) == (1000, 65536, 3600, 2290000000),
            "Different ORDER sender release, target or resource limits",
        )
    }

    pub fn validate_enrolled(&self, reader: &impl crate::StateReader) -> Result<(), LabError> {
        self.validate()?;
        let Some(pid) = &self.profile_id else {
            return Ok(());
        };
        let enrolled = crate::instrument_profile::require_active(reader, pid)?;
        let spec = &enrolled.spec;
        require(
            self.image_manifest_sha256 == spec.image_digest
                && self.launcher_sha256 == spec.launcher_sha256
                && self.launcher_bytes == spec.launcher_bytes
                && self.bundle_sha256 == spec.bundle_sha256
                && self.bundle_bytes == spec.bundle_bytes
                && spec.mount_path.as_deref().is_none_or(|m| m == self.mount_path)
                && self.milli_cpu == spec.resources.milli_cpu
                && self.memory_mib == spec.resources.memory_mib
                && self.sandbox_timeout_seconds == spec.resources.timeout_seconds
                && self.maximum_nano_usd == spec.resources.maximum_reservation_nano_usd
                && spec.retry_policy.automatic_retries == 0,
            "ORDER selection does not match enrolled instrument_profile",
        )
    }
    pub fn command(
        &self,
        wire_sha: &str,
        wire_size: u64,
        mut guards: BTreeMap<String, u64>,
    ) -> Result<Envelope, LabError> {
        self.validate()?;
        validate_digest(wire_sha)?;
        require(
            (1..=4 * 1024 * 1024).contains(&wire_size),
            "Invalid ORDER native wire size",
        )?;
        require(
            guards.insert(format!("attempt:{}", self.attempt_id), 2) == Some(1)
                && guards.get(&format!("queue:{}", self.item_id)) == Some(&3)
                && guards.contains_key(&format!("investigation:{}", self.investigation_id)),
            "Different original ORDER claim guards",
        )?;
        Ok(Envelope {
            schema_version: 2,
            command_type: "attempt.consume_start".into(),
            expected_head: None,
            command_id: id(
                "order-start",
                &[
                    &self.item_id,
                    &digest(&json!(self))?,
                    wire_sha,
                    &wire_size.to_string(),
                ],
            )?,
            payload: json!({"attempt_id":self.attempt_id,"worker_id":self.worker_id}),
            preconditions: guards,
        })
    }
}
