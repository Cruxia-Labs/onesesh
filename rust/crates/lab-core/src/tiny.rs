//! Pure bounds and input-closure checks for the qualified tiny CPU adapter.
//!
//! Float-bearing request bytes retain their original identity. The parsed view
//! is never an alternative request encoding or proof of numerical validity.
//! Current grant versions, actual owned bytes and adapter-release qualification
//! remain responsibilities of the Store and the fixed numerical adapter.
use crate::{invalid, science::GrantBinding, validate_digest, validate_id, LabError};
use serde::{
    de::{DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const PROFILE: &str = "tiny_revision_cpu_v1";
pub const BACKEND: &str = "tiny_revision_v1";
pub const MAX_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_INSTRUMENT_BYTES: usize = 64 * 1024;
pub const MAX_INPUTS: usize = 4;
pub const MAX_OUTPUTS: usize = 16;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TinyInput {
    pub role: String,
    pub artifact_sha256: String,
    pub size_bytes: u64,
    pub grant_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TinyOutput {
    pub slot: String,
    pub maximum_bytes: u64,
    pub required_on_success: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TinyInstrument {
    pub schema_version: u32,
    pub profile: String,
    pub adapter_release_sha256: String,
    pub timeout_seconds: u32,
    pub inputs: Vec<TinyInput>,
    pub outputs: Vec<TinyOutput>,
}
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RequestFile {
    pub name: String,
    pub path: String,
    pub sha: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestDocument {
    schema_version: u32,
    backend: String,
    operation: String,
    files: Vec<RequestFile>,
    parameters: Value,
}
/// Parsed inspection only. Dispatch must retain and deliver the original bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct RequestInfo {
    pub schema_version: u32,
    pub backend: String,
    pub operation: String,
    pub files: Vec<RequestFile>,
    pub parameters: Value,
    pub request_sha256: String,
    pub request_bytes: u64,
}

fn known_role(role: &str) -> bool {
    matches!(
        role,
        "training_data"
            | "evaluation_data"
            | "parent_manifest"
            | "parent_checkpoint"
            | "checkpoint"
    )
}
fn validate_instrument(instrument: &TinyInstrument) -> Result<(), LabError> {
    if instrument.schema_version != 1
        || instrument.profile != PROFILE
        || !(1..=3600).contains(&instrument.timeout_seconds)
        || instrument.inputs.is_empty()
        || instrument.inputs.len() > MAX_INPUTS
        || instrument.outputs.len() > MAX_OUTPUTS
    {
        return Err(invalid("unsupported tiny instrument profile or bounds"));
    }
    validate_digest(&instrument.adapter_release_sha256)?;
    let mut roles = BTreeSet::new();
    let mut grants = BTreeSet::new();
    let mut bytes = 0u64;
    for input in &instrument.inputs {
        validate_digest(&input.artifact_sha256)?;
        validate_id(&input.grant_id)?;
        if !known_role(&input.role)
            || !roles.insert(&input.role)
            || !grants.insert(&input.grant_id)
            || input.size_bytes == 0
            || input.size_bytes > MAX_ARTIFACT_BYTES
        {
            return Err(invalid("invalid tiny input role, grant or size"));
        }
        bytes = bytes
            .checked_add(input.size_bytes)
            .ok_or_else(|| invalid("tiny input size overflow"))?;
    }
    if bytes > MAX_ARTIFACT_BYTES {
        return Err(invalid("tiny input total exceeds bound"));
    }
    let mut slots = BTreeSet::new();
    let mut bytes = 0u64;
    for output in &instrument.outputs {
        validate_id(&output.slot)?;
        if !slots.insert(&output.slot) || output.maximum_bytes > MAX_ARTIFACT_BYTES {
            return Err(invalid("invalid tiny output slot or size"));
        }
        bytes = bytes
            .checked_add(output.maximum_bytes)
            .ok_or_else(|| invalid("tiny output size overflow"))?;
    }
    if bytes > MAX_ARTIFACT_BYTES {
        return Err(invalid("tiny output total exceeds bound"));
    }
    if !instrument
        .outputs
        .iter()
        .any(|output| output.slot == "adapter_result" && output.required_on_success)
    {
        return Err(invalid(
            "tiny instrument must retain adapter_result provenance",
        ));
    }
    Ok(())
}
pub fn decode_instrument(bytes: &[u8]) -> Result<TinyInstrument, LabError> {
    if bytes.is_empty() || bytes.len() > MAX_INSTRUMENT_BYTES {
        return Err(invalid("tiny instrument byte bound exceeded"));
    }
    let instrument: TinyInstrument = serde_json::from_value(crate::decode_record_json(bytes)?)
        .map_err(|_| invalid("invalid tiny instrument fields"))?;
    validate_instrument(&instrument)?;
    Ok(instrument)
}

/// This checks captured access provenance, not its current validity. The commit
/// path must still compare every captured grant with current authoritative state.
pub fn validate_grants(
    instrument: &TinyInstrument,
    bindings: &[GrantBinding],
) -> Result<(), LabError> {
    validate_instrument(instrument)?;
    if bindings.len() > crate::science::MAX_GRANTS {
        return Err(invalid("tiny grant closure exceeds bound"));
    }
    let mut grants = BTreeMap::new();
    for binding in bindings {
        validate_id(&binding.grant_id)?;
        validate_digest(&binding.artifact_sha256)?;
        if binding.version == 0
            || binding.version > i64::MAX as u64
            || grants.insert(binding.grant_id.as_str(), binding).is_some()
        {
            return Err(invalid("invalid captured tiny grant binding"));
        }
    }
    for input in &instrument.inputs {
        let binding = grants
            .get(input.grant_id.as_str())
            .ok_or_else(|| invalid("tiny input lacks its named captured grant"))?;
        if binding.artifact_sha256 != input.artifact_sha256 {
            return Err(invalid("tiny input hash differs from its named grant"));
        }
    }
    Ok(())
}

pub fn validate_request(instrument: &TinyInstrument, raw: &[u8]) -> Result<RequestInfo, LabError> {
    Ok(inspect_request(instrument, raw)?.0)
}

/// Bind the numerical request to the selected adapter before emitting a worker
/// packet. The instrument names the canonical metadata *without* its self-hash.
/// The wire description includes that hash. Archived preimages must themselves
/// be canonical, since their original bytes are the object selected by digest.
/// Runtime custody, grants and prospective timing are checked by their owners.
pub fn validate_request_for_release(
    instrument: &TinyInstrument,
    raw: &[u8],
    release_bytes: &[u8],
) -> Result<RequestInfo, LabError> {
    use crate::evaluation::prospective;
    let (info, draw) = inspect_request(instrument, raw)?;
    if release_bytes.len() > MAX_INSTRUMENT_BYTES {
        return Err(invalid("tiny numerical release exceeds bound"));
    }
    let mut release = crate::decode_record_json(release_bytes)?;
    let fields = release
        .as_object_mut()
        .ok_or_else(|| invalid("tiny release must be an object"))?;
    let self_hash = fields.remove("release_sha256");
    let expected_fields = [
        "schema_version",
        "adapter",
        "executable",
        "python",
        "interpreter_sha256",
        "torch_version",
        "numpy_version",
        "source_sha256",
    ];
    if fields.len() != expected_fields.len()
        || !expected_fields
            .iter()
            .all(|field| fields.contains_key(*field))
    {
        return Err(invalid("tiny numerical release fields differ"));
    }
    let preimage = crate::canonical_record_bytes(&release)?;
    let expected = &instrument.adapter_release_sha256;
    if self_hash
        .as_ref()
        .is_some_and(|h| h.as_str() != Some(expected.as_str()))
        || (self_hash.is_none() && preimage != release_bytes)
        || format!("{:x}", Sha256::digest(&preimage)) != *expected
    {
        return Err(invalid(
            "tiny numerical release differs from selected digest",
        ));
    }
    match (
        release["schema_version"].as_u64(),
        release["adapter"].as_str(),
        draw,
    ) {
        // The legacy loader separately validates and measures this release.
        (Some(1), Some("rust_tiny_local_v1"), None) => (),
        (Some(2), Some(prospective::ADAPTER), Some(draw)) => {
            draw.check_release(&preimage, expected)?
        }
        _ => {
            return Err(invalid(
                "tiny request and numerical release profiles differ",
            ))
        }
    }
    Ok(info)
}

fn inspect_request(
    instrument: &TinyInstrument,
    raw: &[u8],
) -> Result<(RequestInfo, Option<crate::evaluation::prospective::Draw>), LabError> {
    use crate::evaluation::prospective;
    validate_instrument(instrument)?;
    if raw.is_empty() || raw.len() > MAX_REQUEST_BYTES {
        return Err(invalid("tiny request byte bound exceeded"));
    }
    // The Python bridge and fixed launcher count the original request alongside
    // decoded input bytes. Reject before consumption, not after staging a run.
    let decoded_total = instrument
        .inputs
        .iter()
        .try_fold(raw.len() as u64, |total, input| {
            total.checked_add(input.size_bytes)
        })
        .ok_or_else(|| invalid("tiny request and input aggregate overflow"))?;
    if decoded_total > MAX_ARTIFACT_BYTES {
        return Err(invalid("tiny request and inputs exceed bridge bound"));
    }
    let mut decoder = serde_json::Deserializer::from_slice(raw);
    decoder.disable_recursion_limit();
    let parsed = ScientificValue(0)
        .deserialize(&mut decoder)
        .map_err(|_| invalid("tiny request requires bounded unique-key finite JSON"))?;
    decoder
        .end()
        .map_err(|_| invalid("tiny request has trailing data"))?;
    let request: RequestDocument =
        serde_json::from_value(parsed).map_err(|_| invalid("invalid tiny request fields"))?;
    if request.schema_version != 1
        || request.backend != BACKEND
        || !matches!(
            request.operation.as_str(),
            "initialize" | "train" | "fork" | "evaluate"
        )
        || !request.parameters.is_object()
        || request.files.is_empty()
        || request.files.len() > MAX_INPUTS
    {
        return Err(invalid(
            "unsupported tiny request schema, operation or shape",
        ));
    }
    let mut refs = BTreeMap::new();
    for file in &request.files {
        validate_digest(&file.sha)?;
        if !known_role(&file.name)
            || file.path != format!("{}.artifact", file.name)
            || refs.insert(file.name.as_str(), file.sha.as_str()).is_some()
        {
            return Err(invalid("tiny request file role/path is invalid"));
        }
    }
    let expected: BTreeMap<_, _> = instrument
        .inputs
        .iter()
        .map(|input| (input.role.as_str(), input.artifact_sha256.as_str()))
        .collect();
    if refs != expected {
        return Err(invalid(
            "tiny request input closure differs from instrument",
        ));
    }
    let roles: BTreeSet<_> = refs.keys().copied().collect();
    let parent: BTreeSet<_> = ["parent_checkpoint", "parent_manifest", "training_data"]
        .into_iter()
        .collect();
    let train: BTreeSet<_> = ["checkpoint", "training_data"].into_iter().collect();
    let evaluated_parent: BTreeSet<_> = ["evaluation_data", "parent_checkpoint", "parent_manifest"]
        .into_iter()
        .collect();
    let evaluated_checkpoint: BTreeSet<_> = ["checkpoint", "evaluation_data", "training_data"]
        .into_iter()
        .collect();
    let permitted = match request.operation.as_str() {
        "initialize" => roles == parent,
        "train" | "fork" => roles == train,
        "evaluate" => {
            request
                .parameters
                .get("evaluation_name")
                .and_then(Value::as_str)
                == Some("dev")
                && (roles == evaluated_parent || roles == evaluated_checkpoint)
        }
        _ => false,
    };
    if !permitted {
        return Err(invalid(
            "tiny operation input roles or evaluation partition are not permitted",
        ));
    }
    // An incomplete extension, explicit null, or foreign profile cannot fall
    // through to the historical V1 evaluator. The prior V1 parameter surface
    // is preserved when none of the three reserved members are present.
    let draw = if prospective::EXTENSION
        .iter()
        .any(|key| request.parameters.get(*key).is_some())
    {
        if request.operation != "evaluate"
            || !request
                .files
                .windows(2)
                .all(|files| files[0].name < files[1].name)
        {
            return Err(invalid(
                "prospective evaluation operation or role order differs",
            ));
        }
        Some(prospective::Draw::from_request(
            &request.parameters,
            roles == evaluated_checkpoint,
        )?)
    } else {
        None
    };
    Ok((
        RequestInfo {
            schema_version: request.schema_version,
            backend: request.backend,
            operation: request.operation,
            files: request.files,
            parameters: request.parameters,
            request_sha256: format!("{:x}", Sha256::digest(raw)),
            request_bytes: raw.len() as u64,
        },
        draw,
    ))
}

// Deliberately separate from the daemon's integer command/receipt codec. This
// parser supplies only a bounded inspection view; it never changes wire bytes.
struct ScientificValue(usize);
impl<'de> DeserializeSeed<'de> for ScientificValue {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        if self.0 > MAX_DEPTH {
            return Err(serde::de::Error::custom("tiny request depth exceeded"));
        }
        deserializer.deserialize_any(ScientificVisitor(self.0))
    }
}
struct ScientificVisitor(usize);
impl<'de> Visitor<'de> for ScientificVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("bounded finite JSON with unique keys")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("nonfinite tiny parameter"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.into()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(ScientificValue(self.0 + 1))? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(serde::de::Error::custom("duplicate tiny JSON key"));
            }
            values.insert(key, map.next_value_seed(ScientificValue(self.0 + 1))?);
        }
        Ok(Value::Object(values))
    }
}

#[cfg(test)]
mod admission_bounds_tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> (TinyInstrument, Vec<u8>) {
        let instrument = TinyInstrument {
            schema_version: 1,
            profile: PROFILE.into(),
            adapter_release_sha256: "a".repeat(64),
            timeout_seconds: 30,
            inputs: vec![
                TinyInput {
                    role: "training_data".into(),
                    artifact_sha256: "1".repeat(64),
                    size_bytes: 1,
                    grant_id: "training".into(),
                },
                TinyInput {
                    role: "checkpoint".into(),
                    artifact_sha256: "2".repeat(64),
                    size_bytes: 1,
                    grant_id: "checkpoint".into(),
                },
            ],
            outputs: vec![TinyOutput {
                slot: "adapter_result".into(),
                maximum_bytes: 8192,
                required_on_success: true,
            }],
        };
        let raw = serde_json::to_vec(&json!({"schema_version":1,"backend":BACKEND,"operation":"train",
            "files":instrument.inputs.iter().map(|input|json!({"name":input.role,"path":format!("{}.artifact",input.role),"sha":input.artifact_sha256})).collect::<Vec<_>>(),
            "parameters":{"updates":1}})).unwrap();
        (instrument, raw)
    }

    #[test]
    fn request_plus_input_exact_bound_is_admitted_and_one_extra_byte_is_rejected() {
        let (mut instrument, raw) = fixture();
        instrument.inputs[1].size_bytes = MAX_ARTIFACT_BYTES - raw.len() as u64 - 1;
        let info = validate_request(&instrument, &raw).unwrap();
        assert_eq!(info.request_sha256, format!("{:x}", Sha256::digest(&raw)));
        instrument.inputs[1].size_bytes += 1;
        // The input descriptors alone still fit; combined transport does not.
        decode_instrument(&serde_json::to_vec(&instrument).unwrap()).unwrap();
        assert!(validate_request(&instrument, &raw).is_err());
    }

    #[test]
    fn adapter_result_must_be_declared_required_before_any_request_is_admitted() {
        let (instrument, raw) = fixture();
        decode_instrument(&serde_json::to_vec(&instrument).unwrap()).unwrap();
        for missing in [false, true] {
            let mut bad = instrument.clone();
            if missing {
                bad.outputs.clear();
            } else {
                bad.outputs[0].required_on_success = false;
            }
            assert!(decode_instrument(&serde_json::to_vec(&bad).unwrap()).is_err());
            assert!(validate_request(&bad, &raw).is_err());
        }
    }
}
