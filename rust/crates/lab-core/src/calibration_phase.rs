//! Closed envelope for a phase reconstructed from the enrolled worker's originals.
use crate::{invalid, key, payload, sandbox, validate_id, Envelope, LabError};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const COMMAND: &str = "catechism.observe_calibration_worker";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    attempt_id: String,
    stage: String,
}

pub fn validate(c: &Envelope) -> Result<(), LabError> {
    let p: Request = payload(&c.payload)?;
    validate_id(&p.attempt_id)?;
    let phases: &[&str] = match p.stage.as_str() {
        "task" => &["create", "task"],
        "status" => &["status"],
        _ => return Err(invalid("unknown calibration phase")),
    };
    let entity = key("attempt", &p.attempt_id);
    let version = c.preconditions.get(&entity).copied().unwrap_or(0);
    let mut expected = BTreeMap::from([(entity, version)]);
    for phase in phases {
        expected.insert(sandbox::phase_key(&p.attempt_id, phase)?, 0);
    }
    let suffix = format!("{:x}", Sha256::digest(p.attempt_id.as_bytes()));
    if c.command_type != COMMAND || c.expected_head.is_some() || version == 0
        || c.command_id != format!("calibration-{}-{suffix}", p.stage)
        || c.preconditions != expected
    {
        return Err(invalid("calibration phase identity or preconditions differ"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{request_hash, validate_envelope};
    use serde_json::json;

    #[test]
    fn phase_envelope_hashes_only_the_selected_stage_and_its_rows() {
        let attempt = "attempt-fixture";
        for (stage, phases) in [("task", vec!["create", "task"]), ("status", vec!["status"])] {
            let mut preconditions = BTreeMap::from([(key("attempt", attempt), 4)]);
            for p in phases {
                preconditions.insert(sandbox::phase_key(attempt, p).unwrap(), 0);
            }
            let c = Envelope {
                command_id: format!("calibration-{stage}-{:x}", Sha256::digest(attempt.as_bytes())),
                command_type: COMMAND.into(), schema_version: 2, expected_head: None,
                payload: json!({"attempt_id":attempt,"stage":stage}), preconditions,
            };
            assert!(request_hash(&c).is_ok());
            let mut wrong = c.clone();
            wrong.payload["attempt_id"] = json!("other");
            assert!(validate_envelope(&wrong).is_err());
            let mut wrong = c.clone();
            wrong.preconditions.insert(sandbox::phase_key(attempt, stage).unwrap(), 1);
            assert!(validate_envelope(&wrong).is_err());
            let mut wrong = c;
            wrong.payload["extra"] = json!(true);
            assert!(validate_envelope(&wrong).is_err());
        }
    }
}
