//! A finite historical-log observation on the already acknowledged Modal image.
use crate::{olmo_import_status as prior, reserved_paid as paid, *};
use sha2::{Digest, Sha256};

pub use prior::{Data, Evidence, Observe, StatusObservation};

pub const KIND: &str = "olmo_import_archive";
pub const KEY: &str = "olmo_import_archive:original";
pub const CONSUME: &str = "olmo_import_archive.consume";
pub const OBSERVE: &str = "olmo_import_archive.observe";
pub const CONSUME_ID: &str = "olmo-import-original-archive-consume-01";
pub const OBSERVE_ID: &str = "olmo-import-original-archive-observe-01";
pub const OBSERVATION: &str =
    "provobs-e69bf89dd0d1cc9c32a78a8cb1c817faf504ed3a1cd316b64a6ecbc9f89ebae0";
pub const CLOSED_HEAD: &str = "209d8f4f656f5e1646d67a98e7ab52a5d822fe323aacdf196641a2236e0f0a79";
pub const PRIOR_RESULT: &str = "d4c12c215c133ec65fd2b902b1c5acb9752f35c8aafe280c888dd49521102da8";
pub const PRIOR_RECEIPT: &str = "5184ee12097b85de83a8d867134249c8a9dd2a8cd87256435067b4e5c7812276";
pub const MAX_PAGES: usize = 4;
pub const MAX_RESPONSE_BYTES: usize = 8 << 20;
pub const MAX_WINDOW_SECONDS: u64 = 300;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Consume {
    pub original_observation_id: String,
    pub last_read_observation_id: String,
    pub prior_status_observation_id: String,
    pub collector_sha256: String,
}

pub fn collector_sha256() -> String {
    format!(
        "{:x}",
        Sha256::digest(include_bytes!(
            "../../../../src/research_lab/olmo_image_archive_collector.py"
        ))
    )
}

pub fn is_command(kind: &str) -> bool {
    matches!(kind, CONSUME | OBSERVE)
}

pub fn validate(c: &Envelope) -> Result<(), LabError> {
    match (c.command_type.as_str(), c.command_id.as_str()) {
        (CONSUME, CONSUME_ID) => {
            let q: Consume = payload(&c.payload)?;
            if q.original_observation_id != prior::ORIGINAL
                || q.last_read_observation_id != prior::LAST
                || q.prior_status_observation_id != prior::OBSERVATION
                || q.collector_sha256 != collector_sha256()
                || c.expected_head.as_deref() != Some(CLOSED_HEAD)
            {
                return Err(invalid(
                    "archive selection differs from the closed image and prior status",
                ));
            }
        }
        (OBSERVE, OBSERVE_ID) => {
            let q: Observe = payload(&c.payload)?;
            validate_digest(&q.result_sha256)?;
            if q.observation_id != OBSERVATION {
                return Err(invalid("archive observation identity differs"));
            }
        }
        _ => return Err(invalid("unexpected archive command identity")),
    }
    Ok(())
}

pub fn current(r: &impl StateReader) -> Result<Option<Data>, LabError> {
    prior::current_for(r, KEY, &collector_sha256(), OBSERVATION)
}

pub fn precondition_keys() -> Vec<String> {
    let mut keys = prior::precondition_keys();
    keys.push(KEY.into());
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_authority_cannot_select_another_origin_or_widen_the_window() {
        let c = Envelope {
            schema_version: 2,
            command_id: CONSUME_ID.into(),
            command_type: CONSUME.into(),
            expected_head: Some(CLOSED_HEAD.into()),
            preconditions: precondition_keys().into_iter().map(|k| (k, 0)).collect(),
            payload: json!({"original_observation_id":prior::ORIGINAL,"last_read_observation_id":prior::LAST,
                "prior_status_observation_id":prior::OBSERVATION,"collector_sha256":collector_sha256()}),
        };
        validate_envelope(&c).unwrap();
        for (field, replacement) in [
            ("prior_status_observation_id", json!(prior::LAST)),
            ("collector_sha256", json!(prior::collector_sha256())),
            ("maximum_pages", json!(5)),
        ] {
            let mut other = c.clone();
            other.payload[field] = replacement;
            assert!(validate_envelope(&other).is_err());
        }
        let mut stale = c;
        stale.expected_head = Some(prior::CLOSED_HEAD.into());
        assert!(validate_envelope(&stale).is_err());
    }
}

pub fn transition(
    c: &Envelope,
    r: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    validate(c)?;
    for k in precondition_keys() {
        require_precondition(c, &k)?;
    }
    for (k, version) in &c.preconditions {
        if read(r, k)?.map_or(0, |row| row.version) != *version {
            return Err(conflict("archive precondition changed"));
        }
    }
    prior::check_held_origin(r)?;
    let last = prior::current(r)?
        .and_then(|d| d.observation)
        .ok_or_else(|| conflict("verified previous image observation required"))?;
    if last.outcome != paid::Outcome::Uncertain
        || last.result_sha256 != PRIOR_RESULT
        || last.receipt.sha256 != PRIOR_RECEIPT
        || last.receipt.size_bytes != 261
    {
        return Err(conflict(
            "original inconclusive response or receipt differs",
        ));
    }
    let mut writes = Vec::new();
    match (c.command_type.as_str(), evidence) {
        (CONSUME, Evidence::Consume) => {
            absent(r, KEY)?;
            writes.push(created(
                KIND,
                "original",
                to_value(Data {
                    collector_sha256: collector_sha256(),
                    observation: None,
                })?,
            ));
        }
        (OBSERVE, Evidence::Observe { outcome, receipt }) => {
            let mut data =
                current(r)?.ok_or_else(|| conflict("archive window was never consumed"))?;
            if data.observation.is_some() || *outcome == paid::Outcome::Refused {
                return Err(conflict("archive attachment already used or invalid"));
            }
            let q: Observe = payload(&c.payload)?;
            writes.extend(paid::private_mark(r, receipt)?);
            data.observation = Some(StatusObservation {
                observation_id: q.observation_id,
                outcome: *outcome,
                receipt: receipt.clone(),
                result_sha256: q.result_sha256,
            });
            writes.push(changed(required(r, KEY)?, to_value(data)?)?);
        }
        _ => return Err(invalid("archive evidence does not match the command")),
    }
    Ok(Transition {
        writes,
        outcome: json!({
            "archive_read_consumed": true, "maximum_pages": MAX_PAGES, "maximum_response_bytes": MAX_RESPONSE_BYTES,
            "maximum_window_seconds": MAX_WINDOW_SECONDS, "observation_id": (c.command_type == OBSERVE).then_some(OBSERVATION),
            "holds_released": false, "settled": false, "dispatch_authorized": false, "scientific_claim": false,
        }),
    })
}
