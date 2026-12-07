//! Double-Crux Adversarial Collider (`collision.{propose,cosign,settle}`).
//!
//! Enforces the three-step scientific falsification contract between two rival
//! hypotheses (`H_A` vs `H_B`, e.g. contradicting arXiv papers):
//!   1. `collision.propose`: Agent A proposes a discriminating Python/GPU
//!      experiment (`discriminator_sha256`), integer threshold (`threshold_micros`),
//!      and signs with `proposer_ed25519_pubkey`.
//!   2. `collision.cosign`: Agent B (`cosigner_ed25519_pubkey != proposer_ed25519_pubkey`)
//!      counter-signs the exact canonical contract (`expected_contract_sha256`) and
//!      anchors the pre-commitment (`rekor_entry_uuid` / `prereg_sha256`).
//!   3. `collision.settle`: Settles the single `block_network=True` sandbox observation
//!      (`observed_metric_micros`) and deterministically retracts the falsified claim:
//!      - `observed_metric_micros > threshold_micros`  => `retract_h_b` (when `greater_retracts == "H_B"`)
//!      - `observed_metric_micros <= threshold_micros` => `retract_h_a`

use crate::{
    absent, canonical_record_bytes, changed, conflict, corrupt, created, invalid, key, one,
    parse_stored, payload, require_precondition, required, to_value, validate_digest, validate_id,
    Entity, Envelope, LabError, StateReader, Transition,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const KIND: &str = "scientific_collision";
pub const SCHEMA: &str = "onesesh.collision.contract/1";
pub const PROPOSE: &str = "collision.propose";
pub const COSIGN: &str = "collision.cosign";
pub const SETTLE: &str = "collision.settle";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CollisionStatus {
    Proposed,
    CoSigned,
    Settled,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CollisionSpec {
    pub schema: String,
    pub collision_id: String,
    pub paper_a_ref: String,
    pub paper_b_ref: String,
    pub hypothesis_a: String,
    pub hypothesis_b: String,
    pub discriminator_sha256: String,
    pub dataset_sha256: String,
    pub metric_name: String,
    pub threshold_micros: i64,
    pub greater_retracts: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProposeRequest {
    pub spec: CollisionSpec,
    pub expected_contract_sha256: String,
    pub proposer_ed25519_pubkey: String,
    pub proposer_ed25519_sig: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CosignRequest {
    pub collision_id: String,
    pub expected_contract_sha256: String,
    pub cosigner_ed25519_pubkey: String,
    pub cosigner_ed25519_sig: String,
    pub prereg_witness_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SettleRequest {
    pub collision_id: String,
    pub execution_report_sha256: String,
    pub observed_metric_micros: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CollisionSettlement {
    pub execution_report_sha256: String,
    pub observed_metric_micros: i64,
    pub retracted_hypothesis: String,
    pub surviving_hypothesis: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoredCollision {
    pub spec: CollisionSpec,
    pub contract_sha256: String,
    pub status: CollisionStatus,
    pub proposer_ed25519_pubkey: String,
    pub proposer_ed25519_sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cosigner_ed25519_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cosigner_ed25519_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prereg_witness_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement: Option<CollisionSettlement>,
}

pub fn is_command(command_type: &str) -> bool {
    matches!(command_type, PROPOSE | COSIGN | SETTLE)
}

fn validate_b64url_token(s: &str, expected_chars: usize, label: &str) -> Result<(), LabError> {
    if s.len() != expected_chars
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(invalid(label));
    }
    Ok(())
}

fn validate_nonempty_text(s: &str, max_len: usize, label: &str) -> Result<(), LabError> {
    if s.is_empty() || s.len() > max_len {
        return Err(invalid(label));
    }
    Ok(())
}

pub fn compute_contract_sha256(spec: &CollisionSpec) -> Result<String, LabError> {
    let val = to_value(spec)?;
    let raw = canonical_record_bytes(&val)?;
    Ok(format!("{:x}", Sha256::digest(raw)))
}

pub fn validate_spec(spec: &CollisionSpec) -> Result<String, LabError> {
    if spec.schema != SCHEMA {
        return Err(invalid("collision schema must be onesesh.collision.contract/1"));
    }
    validate_id(&spec.collision_id)?;
    validate_nonempty_text(&spec.paper_a_ref, 160, "invalid paper_a_ref")?;
    validate_nonempty_text(&spec.paper_b_ref, 160, "invalid paper_b_ref")?;
    if spec.paper_a_ref == spec.paper_b_ref {
        return Err(invalid("paper_a_ref and paper_b_ref must be distinct"));
    }
    validate_nonempty_text(&spec.hypothesis_a, 512, "invalid hypothesis_a")?;
    validate_nonempty_text(&spec.hypothesis_b, 512, "invalid hypothesis_b")?;
    validate_digest(&spec.discriminator_sha256)?;
    validate_digest(&spec.dataset_sha256)?;
    validate_nonempty_text(&spec.metric_name, 96, "invalid metric_name")?;
    if !matches!(spec.greater_retracts.as_str(), "H_A" | "H_B") {
        return Err(invalid("greater_retracts must be H_A or H_B"));
    }
    compute_contract_sha256(spec)
}

pub fn compute_falsification(
    threshold_micros: i64,
    greater_retracts: &str,
    observed_metric_micros: i64,
) -> (String, String) {
    let is_greater = observed_metric_micros > threshold_micros;
    let retract_b = match greater_retracts {
        "H_B" => is_greater,
        _ => !is_greater,
    };
    if retract_b {
        ("H_B".into(), "H_A".into())
    } else {
        ("H_A".into(), "H_B".into())
    }
}

pub fn validate(envelope: &Envelope) -> Result<(), LabError> {
    match envelope.command_type.as_str() {
        PROPOSE => {
            let req: ProposeRequest = payload(&envelope.payload)?;
            validate_digest(&req.expected_contract_sha256)?;
            validate_b64url_token(&req.proposer_ed25519_pubkey, 43, "invalid proposer Ed25519 pubkey")?;
            validate_b64url_token(&req.proposer_ed25519_sig, 86, "invalid proposer Ed25519 signature")?;
            let computed = validate_spec(&req.spec)?;
            if computed != req.expected_contract_sha256 {
                return Err(invalid("expected_contract_sha256 does not match canonical CollisionSpec"));
            }
            require_precondition(envelope, &key(KIND, &req.spec.collision_id))?;
            Ok(())
        }
        COSIGN => {
            let req: CosignRequest = payload(&envelope.payload)?;
            validate_id(&req.collision_id)?;
            validate_digest(&req.expected_contract_sha256)?;
            validate_digest(&req.prereg_witness_sha256)?;
            validate_b64url_token(&req.cosigner_ed25519_pubkey, 43, "invalid cosigner Ed25519 pubkey")?;
            validate_b64url_token(&req.cosigner_ed25519_sig, 86, "invalid cosigner Ed25519 signature")?;
            require_precondition(envelope, &key(KIND, &req.collision_id))?;
            Ok(())
        }
        SETTLE => {
            let req: SettleRequest = payload(&envelope.payload)?;
            validate_id(&req.collision_id)?;
            validate_digest(&req.execution_report_sha256)?;
            require_precondition(envelope, &key(KIND, &req.collision_id))?;
            Ok(())
        }
        _ => Err(invalid("unsupported scientific collision command")),
    }
}

pub fn read_collision(
    reader: &impl StateReader,
    collision_id: &str,
) -> Result<(Entity, StoredCollision), LabError> {
    validate_id(collision_id)?;
    let entity = required(reader, &key(KIND, collision_id))?;
    let stored: StoredCollision = parse_stored(&entity.data)?;
    if stored.spec.collision_id != collision_id {
        return Err(corrupt("stored collision_id mismatch"));
    }
    let computed = validate_spec(&stored.spec).map_err(|_| corrupt("stored collision spec invalid"))?;
    if computed != stored.contract_sha256 {
        return Err(corrupt("stored collision contract_sha256 mismatch"));
    }
    Ok((entity, stored))
}

pub fn decide(envelope: &Envelope, reader: &impl StateReader) -> Result<Transition, LabError> {
    validate(envelope)?;
    match envelope.command_type.as_str() {
        PROPOSE => {
            let req: ProposeRequest = payload(&envelope.payload)?;
            let contract_sha256 = validate_spec(&req.spec)?;
            let entity_key = key(KIND, &req.spec.collision_id);
            absent(reader, &entity_key)?;
            let cid = req.spec.collision_id.clone();
            let stored = StoredCollision {
                spec: req.spec,
                contract_sha256,
                status: CollisionStatus::Proposed,
                proposer_ed25519_pubkey: req.proposer_ed25519_pubkey,
                proposer_ed25519_sig: req.proposer_ed25519_sig,
                cosigner_ed25519_pubkey: None,
                cosigner_ed25519_sig: None,
                prereg_witness_sha256: None,
                settlement: None,
            };
            Ok(one(created(KIND, &cid, to_value(stored)?)))
        }
        COSIGN => {
            let req: CosignRequest = payload(&envelope.payload)?;
            let (entity, mut stored) = read_collision(reader, &req.collision_id)?;
            require_precondition(envelope, &entity.key)?;
            if stored.status != CollisionStatus::Proposed {
                return Err(conflict("collision must be in Proposed state to cosign"));
            }
            if stored.contract_sha256 != req.expected_contract_sha256 {
                return Err(conflict("cosign contract_sha256 mismatch"));
            }
            if stored.proposer_ed25519_pubkey == req.cosigner_ed25519_pubkey {
                return Err(invalid("adversarial collision requires distinct proposer and cosigner Ed25519 keys"));
            }
            stored.status = CollisionStatus::CoSigned;
            stored.cosigner_ed25519_pubkey = Some(req.cosigner_ed25519_pubkey);
            stored.cosigner_ed25519_sig = Some(req.cosigner_ed25519_sig);
            stored.prereg_witness_sha256 = Some(req.prereg_witness_sha256);
            Ok(one(changed(entity, to_value(stored)?)?))
        }
        SETTLE => {
            let req: SettleRequest = payload(&envelope.payload)?;
            let (entity, mut stored) = read_collision(reader, &req.collision_id)?;
            require_precondition(envelope, &entity.key)?;
            if stored.status != CollisionStatus::CoSigned {
                return Err(conflict("collision cannot settle before adversarial cosignature"));
            }
            let (retracted, surviving) = compute_falsification(
                stored.spec.threshold_micros,
                &stored.spec.greater_retracts,
                req.observed_metric_micros,
            );
            stored.status = CollisionStatus::Settled;
            stored.settlement = Some(CollisionSettlement {
                execution_report_sha256: req.execution_report_sha256,
                observed_metric_micros: req.observed_metric_micros,
                retracted_hypothesis: retracted,
                surviving_hypothesis: surviving,
            });
            Ok(one(changed(entity, to_value(stored)?)?))
        }
        _ => Err(invalid("unsupported scientific collision command")),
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

    fn sample_spec() -> CollisionSpec {
        CollisionSpec {
            schema: SCHEMA.into(),
            collision_id: "col-arxiv-2502-vs-2504".into(),
            paper_a_ref: "arXiv:2501.12948".into(),
            paper_b_ref: "arXiv:2503.14402".into(),
            hypothesis_a: "Trajectory SFT generalizes zero-shot to unseen confound families".into(),
            hypothesis_b: "Trajectory SFT narrows schema exploration; on-policy RL exceeds tau".into(),
            discriminator_sha256: "a".repeat(64),
            dataset_sha256: "b".repeat(64),
            metric_name: "delta_d_exec_grpo_minus_sft".into(),
            threshold_micros: 150_000,
            greater_retracts: "H_A".into(),
        }
    }

    #[test]
    fn propose_cosign_and_settle_enforces_adversarial_falsification() {
        let mut state = MapState::default();
        let spec = sample_spec();
        let c_sha = compute_contract_sha256(&spec).unwrap();
        let pub_a = "A".repeat(43);
        let sig_a = "B".repeat(86);
        let pub_b = "C".repeat(43);
        let sig_b = "D".repeat(86);

        let env_prop = Envelope {
            schema_version: 2,
            command_id: "cmd-prop-1".into(),
            expected_head: None,
            preconditions: BTreeMap::from([("scientific_collision:col-arxiv-2502-vs-2504".into(), 0)]),
            command_type: PROPOSE.into(),
            payload: json!({
                "spec": spec,
                "expected_contract_sha256": c_sha,
                "proposer_ed25519_pubkey": pub_a,
                "proposer_ed25519_sig": sig_a,
            }),
        };
        let t1 = decide(&env_prop, &state).unwrap();
        state.0.insert(
            t1.writes[0].key.clone(),
            Entity {
                key: t1.writes[0].key.clone(),
                kind: t1.writes[0].kind.clone(),
                version: t1.writes[0].version,
                data: t1.writes[0].data.clone(),
            },
        );

        // Self-cosign with same key must be rejected!
        let bad_cosign = Envelope {
            schema_version: 2,
            command_id: "cmd-cosign-bad".into(),
            expected_head: None,
            preconditions: BTreeMap::from([("scientific_collision:col-arxiv-2502-vs-2504".into(), 1)]),
            command_type: COSIGN.into(),
            payload: json!({
                "collision_id": "col-arxiv-2502-vs-2504",
                "expected_contract_sha256": c_sha,
                "cosigner_ed25519_pubkey": pub_a,
                "cosigner_ed25519_sig": sig_b,
                "prereg_witness_sha256": "e".repeat(64),
            }),
        };
        assert!(decide(&bad_cosign, &state).is_err());

        // Settling before cosign must be rejected!
        let premature_settle = Envelope {
            schema_version: 2,
            command_id: "cmd-settle-early".into(),
            expected_head: None,
            preconditions: BTreeMap::from([("scientific_collision:col-arxiv-2502-vs-2504".into(), 1)]),
            command_type: SETTLE.into(),
            payload: json!({
                "collision_id": "col-arxiv-2502-vs-2504",
                "execution_report_sha256": "f".repeat(64),
                "observed_metric_micros": 420_000,
            }),
        };
        assert!(decide(&premature_settle, &state).is_err());

        // Valid distinct cosign
        let env_cosign = Envelope {
            schema_version: 2,
            command_id: "cmd-cosign-1".into(),
            expected_head: None,
            preconditions: BTreeMap::from([("scientific_collision:col-arxiv-2502-vs-2504".into(), 1)]),
            command_type: COSIGN.into(),
            payload: json!({
                "collision_id": "col-arxiv-2502-vs-2504",
                "expected_contract_sha256": c_sha,
                "cosigner_ed25519_pubkey": pub_b,
                "cosigner_ed25519_sig": sig_b,
                "prereg_witness_sha256": "e".repeat(64),
            }),
        };
        let t2 = decide(&env_cosign, &state).unwrap();
        state.0.insert(
            t2.writes[0].key.clone(),
            Entity {
                key: t2.writes[0].key.clone(),
                kind: t2.writes[0].kind.clone(),
                version: t2.writes[0].version,
                data: t2.writes[0].data.clone(),
            },
        );

        // Valid settle: observed 420_000 > 150_000 with greater_retracts="H_A" => retracts H_A!
        let env_settle = Envelope {
            schema_version: 2,
            command_id: "cmd-settle-1".into(),
            expected_head: None,
            preconditions: BTreeMap::from([("scientific_collision:col-arxiv-2502-vs-2504".into(), 2)]),
            command_type: SETTLE.into(),
            payload: json!({
                "collision_id": "col-arxiv-2502-vs-2504",
                "execution_report_sha256": "f".repeat(64),
                "observed_metric_micros": 420_000,
            }),
        };
        let t3 = decide(&env_settle, &state).unwrap();
        let settled: StoredCollision = serde_json::from_value(t3.writes[0].data.clone()).unwrap();
        assert_eq!(settled.status, CollisionStatus::Settled);
        let s = settled.settlement.unwrap();
        assert_eq!(s.retracted_hypothesis, "H_A");
        assert_eq!(s.surviving_hypothesis, "H_B");
    }
}
