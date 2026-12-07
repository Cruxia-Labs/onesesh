//! Exact private account-charge verification. No transport, credentials, price
//! estimate, investigator disclosure or settlement authority lives in parsing.
use crate::{read_info, request_hash, storage, SqlReader, Store};
use lab_accounting::Money;
use lab_artifacts::ArtifactStore;
use lab_core::{billing as core, provider, Envelope, LabError, StateReader, Transition};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, value::RawValue};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const VERIFIER_PROFILE: &str = "openrouter_account_charge_v1";
/// Versioned public assertions, paraphrased from official documentation. This
/// source and its hash are retained; it is not an invoice or account identity.
pub const CONTRACT_BYTES: &[u8] = include_bytes!("../fixtures/openrouter-account-charge-v1.json");
const MAX_BODY: usize = 16 * 1024 * 1024;
const MAX_LEXEME: usize = 128;

pub enum BillingAdmission {
    Retained(crate::Receipt),
    Pending(BillingSnapshot),
}
pub struct BillingSnapshot {
    command: Envelope,
    generation: String,
    artifacts: ArtifactStore,
    private_artifacts: ArtifactStore,
    bindings: core::Bindings,
}
/// Minted only from owned original acknowledgement bytes and their retained
/// consumed-start provenance. No public fields or deserializer.
pub struct VerifiedBillingCommand {
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    private_root: PathBuf,
    evidence: core::BillingEvidence,
}
fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn require(value: bool, message: &str) -> Result<(), LabError> {
    if value {
        Ok(())
    } else {
        Err(invalid(message))
    }
}
fn hash(bytes: &[u8]) -> String {
    sagrada_lab::sha256(bytes)
}
fn record(value: &impl Serialize) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value).map_err(storage)?)
}

// RawValue keeps the exact monetary token. The recursive walk rejects duplicate
// keys at every level, including unrelated nested metadata, without converting
// any numeric token through an f64 or reserializing the original response.
struct UniqueObject(BTreeMap<String, Box<RawValue>>);
impl<'de> Deserialize<'de> for UniqueObject {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct ObjectVisitor;
        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = UniqueObject;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("unique-key JSON object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut result = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if result.contains_key(&key) {
                        return Err(serde::de::Error::custom("duplicate billing response key"));
                    }
                    result.insert(key, map.next_value::<Box<RawValue>>()?);
                }
                Ok(UniqueObject(result))
            }
        }
        decoder.deserialize_map(ObjectVisitor)
    }
}
fn object(raw: &RawValue) -> Result<BTreeMap<String, Box<RawValue>>, LabError> {
    serde_json::from_str::<UniqueObject>(raw.get())
        .map(|value| value.0)
        .map_err(|_| invalid("billing response object invalid"))
}
fn validate_tree(raw: &RawValue, depth: usize) -> Result<(), LabError> {
    require(depth <= 64, "billing response nesting bound")?;
    match raw.get().as_bytes().first() {
        Some(b'{') => {
            for child in object(raw)?.values() {
                validate_tree(child, depth + 1)?;
            }
        }
        Some(b'[') => {
            let values: Vec<Box<RawValue>> = serde_json::from_str(raw.get())
                .map_err(|_| invalid("billing response array invalid"))?;
            for child in values {
                validate_tree(&child, depth + 1)?;
            }
        }
        _ => {} // RawValue already checked JSON lexical grammar, including strings.
    }
    Ok(())
}
fn raw_document(bytes: &[u8]) -> Result<Box<RawValue>, LabError> {
    require(
        !bytes.is_empty() && bytes.len() <= MAX_BODY,
        "billing response byte bound",
    )?;
    let raw: Box<RawValue> =
        serde_json::from_slice(bytes).map_err(|_| invalid("billing response JSON invalid"))?;
    validate_tree(&raw, 0)?;
    Ok(raw)
}
fn text(fields: &BTreeMap<String, Box<RawValue>>, key: &str) -> Result<String, LabError> {
    serde_json::from_str(
        fields
            .get(key)
            .ok_or_else(|| invalid("billing attribution missing"))?
            .get(),
    )
    .map_err(|_| invalid("billing attribution must be text"))
}
fn currency(fields: &BTreeMap<String, Box<RawValue>>) -> Result<(), LabError> {
    if fields.contains_key("currency") {
        require(
            text(fields, "currency")? == "USD",
            "unsupported billing currency",
        )?;
    }
    Ok(())
}
fn digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}
fn provider_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 200
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Exact nonnegative JSON decimal/exponent to nano-USD. The bounded profile
/// rejects unrepresentable sub-nano amounts rather than rounding or underflow.
fn nano_usd(lexeme: &str) -> Result<Money, LabError> {
    require(
        !lexeme.is_empty() && lexeme.len() <= MAX_LEXEME && lexeme.is_ascii(),
        "charge token bound",
    )?;
    require(
        !lexeme.starts_with('-') && !lexeme.starts_with('+'),
        "negative or invalid charge",
    )?;
    let mut exponent_parts = lexeme.split(['e', 'E']);
    let mantissa = exponent_parts.next().unwrap();
    let exponent = if let Some(raw) = exponent_parts.next() {
        let unsigned = raw
            .strip_prefix('+')
            .or_else(|| raw.strip_prefix('-'))
            .unwrap_or(raw);
        require(
            digits(unsigned) && unsigned.len() <= 4,
            "charge exponent bound",
        )?;
        raw.parse::<i32>()
            .map_err(|_| invalid("charge exponent invalid"))?
    } else {
        0
    };
    require(
        exponent_parts.next().is_none() && (-1000..=1000).contains(&exponent),
        "charge exponent bound",
    )?;
    let mut pieces = mantissa.split('.');
    let integer = pieces.next().unwrap();
    let fraction = pieces.next();
    require(
        digits(integer)
            && (integer.len() == 1 || !integer.starts_with('0'))
            && fraction.is_none_or(digits)
            && pieces.next().is_none(),
        "charge decimal invalid",
    )?;
    let fraction = fraction.unwrap_or("");
    let all = format!("{integer}{fraction}");
    let significant = all.trim_start_matches('0');
    if significant.is_empty() {
        return Ok(Money::ZERO);
    }
    let scale = exponent - i32::try_from(fraction.len()).map_err(storage)? + 9;
    let (base, multiplier) = if scale < 0 {
        let remove = usize::try_from(-scale).map_err(storage)?;
        require(
            remove < significant.len(),
            "charge precision exceeds nano-USD",
        )?;
        let split = significant.len() - remove;
        require(
            significant.as_bytes()[split..].iter().all(|b| *b == b'0'),
            "charge precision exceeds nano-USD",
        )?;
        (&significant[..split], 0u32)
    } else {
        let power = u32::try_from(scale).map_err(storage)?;
        require(
            significant.len() + power as usize <= 19,
            "charge amount overflow",
        )?;
        (significant, power)
    };
    require(base.len() <= 19, "charge amount overflow")?;
    let amount = base
        .parse::<i128>()
        .map_err(|_| invalid("charge amount overflow"))?
        .checked_mul(
            10i128
                .checked_pow(multiplier)
                .ok_or_else(|| invalid("charge amount overflow"))?,
        )
        .ok_or_else(|| invalid("charge amount overflow"))?;
    Money::new(i64::try_from(amount).map_err(|_| invalid("charge amount overflow"))?)
        .map_err(storage)
}

fn private_object(
    binding: &provider::ProviderCollectionBinding,
    slot: &str,
    artifacts: &ArtifactStore,
) -> Result<Vec<u8>, LabError> {
    let item = binding
        .artifacts
        .iter()
        .find(|item| item.slot == slot)
        .ok_or_else(|| invalid("billing original acknowledgement artifact missing"))?;
    let bytes = artifacts.read(&item.artifact_sha256).map_err(storage)?;
    require(
        bytes.len() as u64 == item.size_bytes,
        "billing artifact size changed",
    )?;
    Ok(bytes)
}
fn receipt_bytes(evidence: &core::BillingEvidence) -> Result<Vec<u8>, LabError> {
    let mut value = serde_json::to_value(evidence).map_err(storage)?;
    let fields = value
        .as_object_mut()
        .ok_or_else(|| invalid("billing evidence is not an object"))?;
    fields.remove("receipt_sha256");
    fields.remove("receipt_bytes");
    record(&json!({"schema_version":1,"evidence":value}))
}
fn derive(
    bindings: &core::Bindings,
    artifacts: &ArtifactStore,
    private_artifacts: &ArtifactStore,
) -> Result<core::BillingEvidence, LabError> {
    let collection: provider::CollectionData =
        serde_json::from_value(bindings.collection.data.clone()).map_err(storage)?;
    let binding = collection.binding;
    require(
        binding.transport_profile == provider::LIVE_TRANSPORT_PROFILE
            && binding.route == "openrouter_inferencenet"
            && binding.model == "moonshotai/kimi-k3"
            && binding.account_reference.is_some(),
        "billing requires original live Kimi account channel",
    )?;
    crate::provider::verify_instrument_binding(&binding, artifacts)?;
    crate::provider::private_objects(&binding, private_artifacts)?;
    let metadata_bytes = private_object(&binding, "transport_metadata", private_artifacts)?;
    let metadata = lab_core::decode_record_json(&metadata_bytes)?;
    require(
        metadata["schema_version"] == 1 && metadata["status"] == 200,
        "billing requires exact HTTP200 acknowledgement",
    )?;
    let body = private_object(&binding, "raw_body", private_artifacts)?;
    let raw = raw_document(&body)?;
    let fields = object(&raw)?;
    require(
        text(&fields, "model")? == binding.model && text(&fields, "provider")? == "InferenceNet",
        "billing returned model/provider mismatch",
    )?;
    let request_id = text(&fields, "id")?;
    require(
        provider_identity(&request_id),
        "billing provider request identity invalid",
    )?;
    let normalized = private_object(&binding, "normalized_report", private_artifacts)?;
    let normalized_raw = raw_document(&normalized)?;
    let normalized_fields = object(&normalized_raw)?;
    let headers = metadata["headers"]
        .as_object()
        .ok_or_else(|| invalid("billing transport headers missing"))?;
    // Mirror the existing normalizer's two different identities, without
    // equating a transport request ID to the OpenRouter body/generation ID.
    // Python's `request-id or x-request-id` can yield a final empty string;
    // that present invalid candidate must fail rather than fall back to body.
    let first = headers
        .get("request-id")
        .and_then(serde_json::Value::as_str);
    let second = headers
        .get("x-request-id")
        .and_then(serde_json::Value::as_str);
    let expected_normalized = first
        .filter(|value| !value.is_empty())
        .or(second)
        .unwrap_or(&request_id);
    require(
        provider_identity(expected_normalized)
            && text(&normalized_fields, "provider_request_id")? == expected_normalized,
        "billing normalized transport/provider identity mismatch",
    )?;
    currency(&fields)?;
    let usage = object(
        fields
            .get("usage")
            .ok_or_else(|| invalid("account charge usage missing"))?,
    )?;
    currency(&usage)?;
    let lexeme = usage
        .get("cost")
        .ok_or_else(|| invalid("explicit account charge missing"))?
        .get();
    let amount = nano_usd(lexeme)?;
    let mut evidence = core::BillingEvidence {
        collection_id: collection.collection_id,
        collection_version: bindings.collection.version,
        binding,
        provider_request_id: request_id,
        provider_name: "InferenceNet".into(),
        charge_lexeme: lexeme.to_owned(),
        amount_nano_usd: amount,
        verifier_profile: VERIFIER_PROFILE.into(),
        contract_sha256: hash(CONTRACT_BYTES),
        receipt_sha256: "0".repeat(64),
        receipt_bytes: 0,
    };
    let receipt = receipt_bytes(&evidence)?;
    evidence.receipt_sha256 = hash(&receipt);
    evidence.receipt_bytes = receipt.len() as u64;
    if let Some(entity) = &bindings.billing {
        let existing: core::BillingData =
            serde_json::from_value(entity.data.clone()).map_err(storage)?;
        require(
            existing.evidence == evidence,
            "retained billing fact differs from original acknowledgement",
        )?;
    }
    Ok(evidence)
}
fn retained(
    evidence: &core::BillingEvidence,
    artifacts: &ArtifactStore,
    private_artifacts: &ArtifactStore,
) -> Result<(), LabError> {
    require(
        artifacts.read(&evidence.contract_sha256).map_err(storage)? == CONTRACT_BYTES,
        "billing public contract changed",
    )?;
    let bytes = private_artifacts
        .read(&evidence.receipt_sha256)
        .map_err(storage)?;
    require(
        bytes.len() as u64 == evidence.receipt_bytes && bytes == receipt_bytes(evidence)?,
        "billing private receipt changed",
    )
}

impl BillingSnapshot {
    pub fn verify(self) -> Result<VerifiedBillingCommand, LabError> {
        let evidence = derive(&self.bindings, &self.artifacts, &self.private_artifacts)?;
        if self.bindings.billing.is_some() {
            retained(&evidence, &self.artifacts, &self.private_artifacts)?;
        } else {
            self.artifacts.put(CONTRACT_BYTES).map_err(storage)?;
            self.private_artifacts
                .put(&receipt_bytes(&evidence)?)
                .map_err(storage)?;
        }
        Ok(VerifiedBillingCommand {
            command: self.command,
            generation: self.generation,
            artifact_root: self.artifacts.root().to_path_buf(),
            private_root: self.private_artifacts.root().to_path_buf(),
            evidence,
        })
    }
}
impl Store {
    pub fn billing_admission(&self, command: &Envelope) -> Result<BillingAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        core::validate(command)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? {
                return Err(LabError::Conflict(
                    "command ID already binds a different request".into(),
                ));
            }
            return Ok(BillingAdmission::Retained(receipt));
        }
        let info = self.info()?;
        if command
            .expected_head
            .as_ref()
            .is_some_and(|head| head != &info.head)
        {
            return Err(LabError::Conflict("expected head changed".into()));
        }
        let bindings = core::capture(command, &SqlReader(&self.connection))?;
        let collection: provider::CollectionData =
            serde_json::from_value(bindings.collection.data.clone()).map_err(storage)?;
        crate::provider::verify_origin(&collection.binding, &info.generation, &self.connection)?;
        Ok(BillingAdmission::Pending(BillingSnapshot {
            command: command.clone(),
            generation: info.generation,
            artifacts: self.artifacts.clone(),
            private_artifacts: self.private_artifacts.clone(),
            bindings,
        }))
    }
    pub fn execute_billing(
        &mut self,
        verified: VerifiedBillingCommand,
    ) -> Result<crate::Receipt, LabError> {
        require(
            read_info(&self.connection)?.generation == verified.generation
                && self.artifacts.root() == verified.artifact_root
                && self.private_artifacts.root() == verified.private_root,
            "billing capability belongs to another store",
        )?;
        crate::provider::verify_origin(
            &verified.evidence.binding,
            &verified.generation,
            &self.connection,
        )?;
        self.execute_billing_bound(&verified.command, &verified.evidence)
    }
}
pub(crate) fn replay(
    command: &Envelope,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    private_artifacts: &ArtifactStore,
    connection: &rusqlite::Connection,
    generation: &str,
) -> Result<Transition, LabError> {
    let bindings = core::capture(command, reader)?;
    let evidence = derive(&bindings, artifacts, private_artifacts)?;
    crate::provider::verify_origin(&evidence.binding, generation, connection)?;
    retained(&evidence, artifacts, private_artifacts)?;
    core::decide(command, reader, &evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decimal_tokens_are_exact_and_never_rounded() {
        for (token, amount) in [
            ("0", 0),
            ("0.000000001", 1),
            ("1e-9", 1),
            ("1.20e-8", 12),
            ("1.0000000000", 1_000_000_000),
            ("9e9", 9_000_000_000_000_000_000),
            ("1E+2", 100_000_000_000),
            ("123.456789123", 123_456_789_123),
        ] {
            assert_eq!(nano_usd(token).unwrap().get(), amount, "{token}");
        }
        for token in [
            "",
            "-0",
            "-1",
            "+1",
            "true",
            "null",
            "\"1\"",
            "NaN",
            "Infinity",
            "01",
            "1.",
            ".1",
            "1e",
            "1e1e1",
            "0.0000000001",
            "1e-1000",
            "1.0000000001",
            "9.000000001e9",
            "1e1001",
        ] {
            assert!(nano_usd(token).is_err(), "{token}");
        }
    }
    #[test]
    fn raw_unique_key_walk_preserves_cost_and_rejects_nested_duplicates() {
        let bytes = br#"{"usage":{"cost":1.230000000e-8},"nested":[{"a":1}]}"#;
        let raw = raw_document(bytes).unwrap();
        let fields = object(&raw).unwrap();
        assert_eq!(
            object(&fields["usage"]).unwrap()["cost"].get(),
            "1.230000000e-8"
        );
        assert!(raw_document(br#"{"usage":{"cost":1,"cost":2}}"#).is_err());
        assert!(raw_document(br#"{"nested":[{"x":1,"x":2}]}"#).is_err());
        let deep = format!("{}0{}", "[".repeat(66), "]".repeat(66));
        assert!(raw_document(deep.as_bytes()).is_err());
    }
}
