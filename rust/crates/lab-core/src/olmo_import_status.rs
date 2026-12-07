//! One separately consumed observation of the original OLMo image import.
//! Its receipt is additive. The original read usage and held execution remain intact.
use crate::{execution as ex, reserved_paid as paid, *};
use sha2::{Digest, Sha256};

pub const KIND: &str = "olmo_import_status";
pub const KEY: &str = "olmo_import_status:original";
pub const CONSUME: &str = "olmo_import_status.consume";
pub const OBSERVE: &str = "olmo_import_status.observe";
pub const CONSUME_ID: &str = "olmo-import-original-status-consume-01";
pub const OBSERVE_ID: &str = "olmo-import-original-status-observe-01";
pub const ORIGINAL: &str =
    "provobs-79346eec86452ffdc738032e5f58a905841760cea25edb66a8cee9c08fede0b4";
pub const LAST: &str = "provobs-b2fb0225d49f582ea19c1dc9a8457c322783149ae8691fdbf166d4a1a7a5647e";
pub const IMAGE: &str = "im-zeAJkAAdoEOMkx3M56Pc0j";
pub const CURSOR_SHA256: &str = "9e10b754b4982a8834c2a93e9dd2ad8273e262ba9f8ef1324ce13315829e3ddf";
pub const OBSERVATION: &str =
    "provobs-3e04b68a3bbde3b7d8babac059baca84bc6a7dbf3e5acc79e2fe7f3f9c8f7410";
pub const CLOSED_HEAD: &str = "d6752390cc1488464ce76ea2082695940f5191f50041a54521ff85a3956cb0a8";
pub const EXECUTION: &str = "olmo-import-d80b92c49b58a878414da8fd-image";
pub const ATTEMPT: &str = "olmo-import-d80b92c49b58a878414da8fd-image-attempt";
pub const LAST_READ: &str = "olmo-import-d80b92c49b58a878414da8fd-image-read-8";
const ORIGINAL_COMMAND: &str = "olmo-import-d80b92c49b58a878414da8fd-image-consume";
const IMAGE_RESERVATION: i64 = 2_980_000_000;
const RESPONSE: u64 = 16 * 1024 * 1024;

pub fn collector_sha256() -> String {
    format!(
        "{:x}",
        Sha256::digest(include_bytes!(
            "../../../../src/research_lab/olmo_image_status_collector.py"
        ))
    )
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Consume {
    pub original_observation_id: String,
    pub last_read_observation_id: String,
    pub collector_sha256: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observe {
    pub observation_id: String,
    pub result_sha256: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "stage", rename_all = "snake_case", deny_unknown_fields)]
pub enum Evidence {
    Consume,
    Observe {
        outcome: paid::Outcome,
        receipt: remote::ObjectRef,
    },
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Data {
    pub collector_sha256: String,
    pub observation: Option<StatusObservation>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StatusObservation {
    pub observation_id: String,
    pub outcome: paid::Outcome,
    pub receipt: remote::ObjectRef,
    pub result_sha256: String,
}

pub fn is_command(kind: &str) -> bool {
    matches!(kind, CONSUME | OBSERVE)
}

pub fn validate(c: &Envelope) -> Result<(), LabError> {
    match (c.command_type.as_str(), c.command_id.as_str()) {
        (CONSUME, CONSUME_ID) => {
            let q: Consume = payload(&c.payload)?;
            if q.original_observation_id != ORIGINAL
                || q.last_read_observation_id != LAST
                || q.collector_sha256 != collector_sha256()
                || c.expected_head.as_deref() != Some(CLOSED_HEAD)
            {
                return Err(invalid("supplementary status requires the original closed import and selected collector"));
            }
        }
        (OBSERVE, OBSERVE_ID) => {
            let q: Observe = payload(&c.payload)?;
            validate_digest(&q.result_sha256)?;
            if q.observation_id != OBSERVATION {
                return Err(invalid("supplementary observation identity differs"));
            }
        }
        _ => {
            return Err(invalid(
                "expected the original OLMo status command identity",
            ))
        }
    }
    Ok(())
}

pub fn current(r: &impl StateReader) -> Result<Option<Data>, LabError> {
    current_for(r, KEY, &collector_sha256(), OBSERVATION)
}

pub(crate) fn current_for(r: &impl StateReader, key: &str, collector: &str, observation: &str) -> Result<Option<Data>, LabError> {
    let Some(e) = read(r, key)? else {
        return Ok(None);
    };
    let d: Data = parse_stored(&e.data)?;
    if d.collector_sha256 != collector
        || e.version != if d.observation.is_some() { 2 } else { 1 }
    {
        return Err(corrupt("invalid retained OLMo status selection"));
    }
    if let Some(o) = &d.observation {
        validate_digest(&o.receipt.sha256)?;
        validate_digest(&o.result_sha256)?;
        if o.observation_id != observation
            || o.receipt.size_bytes == 0
            || o.outcome == paid::Outcome::Refused
        {
            return Err(corrupt("invalid retained OLMo status observation"));
        }
    }
    Ok(Some(d))
}

pub fn precondition_keys() -> Vec<String> {
    vec![
        KEY.into(),
        "lab:control".into(),
        "budget:legacy".into(),
        key("execution", EXECUTION),
        key("attempt", ATTEMPT),
        key("reserved_paid_read_usage", EXECUTION),
        key("reserved_paid_image_read", LAST_READ),
        key("reserved_paid_observation", ORIGINAL),
        key("reserved_paid_observation", LAST),
    ]
}

pub(crate) fn check_held_origin(r: &impl StateReader) -> Result<(), LabError> {
    let pause: LabPause = parse_stored(&required(r, "lab:control")?.data)?;
    let (_, attempt) = ex::attempt(r, ATTEMPT)?;
    let (_, e) = ex::execution(r, EXECUTION)?;
    let (_, budget) = ex::budget(r, "legacy")?;
    let purpose = e
        .provisioning
        .as_ref()
        .ok_or_else(|| conflict("original image purpose required"))?;
    let (_, enrollment) = paid::enrollment(r, &purpose.enrollment_id)?;
    let expected = paid::ImageReadAllowance {
        maximum_reads: 8,
        maximum_response_bytes: RESPONSE,
        aggregate_response_bytes: 8 * RESPONSE,
        maximum_timeout_seconds: 60,
    };
    let usage: paid::ImageReadUsage =
        parse_stored(&required(r, &key("reserved_paid_read_usage", EXECUTION))?.data)?;
    let last_read: paid::ImageReadData =
        parse_stored(&required(r, &key("reserved_paid_image_read", LAST_READ))?.data)?;
    let original = paid::observation(r, ORIGINAL)?;
    let last = paid::observation(r, LAST)?;
    if !pause.paused
        || purpose.operation != paid::Operation::ImageBuildImport
        || enrollment.document.image_read_allowance.as_ref() != Some(&expected)
        || e.budget_id != "legacy"
        || e.current_attempt_id != ATTEMPT
        || e.reservation_nano_usd.get() != IMAGE_RESERVATION
        || budget.totals.reserved_nano_usd.get() < i128::from(IMAGE_RESERVATION)
        || e.ledger
            .attempts()
            .last()
            .is_none_or(|p| p.known_cost().is_some())
        || attempt.execution_id != EXECUTION
        || attempt.status != ex::AttemptStatus::StartConsumed
        || attempt.consumption_command_id.as_deref() != Some(ORIGINAL_COMMAND)
        || usage.execution_id != EXECUTION
        || usage.reads != expected.maximum_reads
        || usage.response_bytes != expected.aggregate_response_bytes
        || original.read_id.is_some()
        || last.read_id.as_deref() != Some(LAST_READ)
        || last_read.read_id != LAST_READ
        || last_read.original_observation_id != ORIGINAL
        || last_read.original_receipt != original.receipt
        || last_read.observation_id.as_deref() != Some(LAST)
        || [&original, &last].iter().any(|o| {
            o.execution_id != EXECUTION
                || o.attempt_id != ATTEMPT
                || o.enrollment_id != purpose.enrollment_id
                || o.request_sha256 != e.request_sha256
                || o.consumption_command_id != ORIGINAL_COMMAND
                || o.outcome != paid::Outcome::Uncertain
        })
    {
        return Err(conflict(
            "original held image, exhausted reads and paused custody required",
        ));
    }
    Ok(())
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
        if read(r, k)?.map_or(0, |e| e.version) != *version {
            return Err(conflict("OLMo status precondition changed"));
        }
    }
    check_held_origin(r)?;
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
            let q: Observe = payload(&c.payload)?;
            let mut d =
                current(r)?.ok_or_else(|| conflict("original status read was never consumed"))?;
            if d.observation.is_some() || *outcome == paid::Outcome::Refused {
                return Err(conflict("single status result already used or invalid"));
            }
            writes.extend(paid::private_mark(r, receipt)?);
            d.observation = Some(StatusObservation {
                observation_id: q.observation_id,
                outcome: *outcome,
                receipt: receipt.clone(),
                result_sha256: q.result_sha256,
            });
            writes.push(changed(required(r, KEY)?, to_value(d)?)?);
        }
        _ => return Err(invalid("independent original status evidence required")),
    }
    Ok(Transition {
        writes,
        outcome: json!({"status_read_consumed":true,"observation_id":(c.command_type==OBSERVE).then_some(OBSERVATION),
        "holds_released":false,"settled":false,"scientific_claim":false,"dispatch_authorized":false}),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Clone, Default)]
    struct Rows(BTreeMap<String, Entity>);
    impl StateReader for Rows {
        fn entity(&self, k: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.0.get(k).cloned())
        }
    }
    fn consume(r: &Rows) -> Envelope {
        Envelope {
            schema_version: 2,
            command_id: CONSUME_ID.into(),
            command_type: CONSUME.into(),
            expected_head: Some(CLOSED_HEAD.into()),
            preconditions: precondition_keys()
                .into_iter()
                .map(|k| {
                    let v = r.0.get(&k).map_or(0, |e| e.version);
                    (k, v)
                })
                .collect(),
            payload: json!({"original_observation_id":ORIGINAL,"last_read_observation_id":LAST,"collector_sha256":collector_sha256()}),
        }
    }
    #[test]
    fn cannot_relabel_or_select_another_object_or_sender() {
        let r = Rows::default();
        let c = consume(&r);
        validate_envelope(&c).unwrap();
        assert!(decide(&c, &r).is_err());
        assert_eq!(
            OBSERVATION,
            format!(
                "provobs-{:x}",
                Sha256::digest(format!(
                    "olmo-import-status-read/1\0{IMAGE}\0{LAST}\0{CURSOR_SHA256}"
                ))
            )
        );
        for k in [
            "original_observation_id",
            "last_read_observation_id",
            "collector_sha256",
        ] {
            let mut bad = c.clone();
            bad.payload[k] = json!("bad");
            assert!(validate(&bad).is_err());
        }
        for val in [None, Some("0".repeat(64))] {
            let mut bad = c.clone();
            bad.expected_head = val;
            assert!(validate(&bad).is_err());
        }
        let mut bad = c.clone();
        bad.command_id.push('2');
        assert!(validate(&bad).is_err());
        bad = c.clone();
        bad.payload["image_id"] = json!(IMAGE);
        assert!(validate(&bad).is_err());
    }
    #[test]
    #[ignore = "uses the scoped operator's original public state at sequence 1377"]
    fn actual_original_one_read_enrollment_and_observation_preserve_prior_cost() {
        let bytes = std::fs::read(std::env::var("OLMO_CLOSED_IMPORT_STATE").unwrap()).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(&bytes)),
            "e0ff42187a4b57d857124edda48f497fa3d004b3b75d45e0a6750a3577ea959d"
        );
        let r = Rows(serde_json::from_slice(&bytes).unwrap());
        let c = consume(&r);
        let routed = |c: &Envelope, r: &Rows, inner: Evidence| {
            ex::decide(c, r, &ex::Evidence::OlmoImageStatus(inner))
        };
        assert!(ex::decide(&c, &r, &ex::Evidence::OlmoSetupOwner).is_err());
        let out = routed(&c, &r, Evidence::Consume).unwrap();
        assert_eq!(out.writes.len(), 1);
        assert_eq!(out.writes[0].key, KEY);
        let mut started = r.clone();
        started.0.insert(KEY.into(), out.writes[0].clone());
        assert!(transition(&c, &started, &Evidence::Consume).is_err());
        let mut latest = consume(&started);
        assert!(transition(&latest, &started, &Evidence::Consume).is_err());
        latest.command_id = OBSERVE_ID.into();
        latest.command_type = OBSERVE.into();
        latest.expected_head = None;
        latest.payload = json!({"observation_id":OBSERVATION,"result_sha256":"a".repeat(64)});
        let evidence = Evidence::Observe {
            outcome: paid::Outcome::Completed,
            receipt: remote::ObjectRef {
                sha256: "b".repeat(64),
                size_bytes: 768,
            },
        };
        assert!(transition(&latest, &started, &Evidence::Consume).is_err());
        assert!(transition(&latest, &r, &evidence).is_err());
        for outcome in [
            paid::Outcome::Completed,
            paid::Outcome::Failed,
            paid::Outcome::Uncertain,
        ] {
            let obs = Evidence::Observe {
                outcome,
                receipt: remote::ObjectRef {
                    sha256: "b".repeat(64),
                    size_bytes: 768,
                },
            };
            let out = routed(&latest, &started, obs.clone()).unwrap();
            let mut captured = started.clone();
            for row in out.writes {
                assert!(row.key == KEY || row.kind == "private_archive");
                captured.0.insert(row.key.clone(), row);
            }
            assert_eq!(
                current(&captured)
                    .unwrap()
                    .unwrap()
                    .observation
                    .unwrap()
                    .outcome,
                outcome
            );
            assert!(transition(&latest, &captured, &obs).is_err());
            for (k, old) in &r.0 {
                assert_eq!(captured.0[k], *old);
            }
        }
        for (k, field, v) in [
            (
                key("reserved_paid_read_usage", EXECUTION),
                "reads",
                json!(7),
            ),
            (
                key("reserved_paid_image_read", LAST_READ),
                "observation_id",
                json!(ORIGINAL),
            ),
            ("lab:control".into(), "paused", json!(false)),
        ] {
            let mut changed = r.clone();
            changed.0.get_mut(&k).unwrap().data[field] = v;
            assert!(transition(&c, &changed, &Evidence::Consume).is_err());
        }
    }
}
