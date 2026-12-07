//! Verify the finite, already-committed setup records preceding the replacement.
//! The temporary selection exists only during history checks.
use super::{require, CalibrationScope};
use crate::{read_entity, storage, Receipt, StoreInfo};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{activation::ActivationData, Envelope, LabError};
use rusqlite::Connection;
use serde_json::json;

const FIRST: u64 = 1549;
const CLOSED: u64 = 1553;
const HEAD: &str = "8d00c77e7e9e76e587a25dd3adbd8065ba290f05dc709114e8be9095097e8a8e";
const ORDER: [&str; 5] = [
    "investigation.mode",
    "plan.accept",
    "authority.handoff_revoke",
    "authority.handoff_activate",
    "operating_policy.install",
];

pub(super) struct VerifiedPredecessor {
    commands: Vec<Envelope>,
}

fn recorded(
    db: &Connection,
    sequence: u64,
    generation: &str,
) -> Result<(Envelope, Receipt), LabError> {
    let id: String = db
        .query_row(
            "SELECT command_id FROM events WHERE sequence=?1",
            [crate::integer(sequence)?],
            |r| r.get(0),
        )
        .map_err(storage)?;
    let pair = crate::sandbox::calibration_collection::committed(db, &id, generation, sequence)?;
    require(pair.1.sequence == sequence)?;
    Ok(pair)
}

pub(super) fn verified(
    scope: &CalibrationScope,
    db: &Connection,
    private: &ArtifactStore,
    archives: &ArchiveStore,
    tip: &StoreInfo,
) -> Result<Option<VerifiedPredecessor>, LabError> {
    if tip.sequence < CLOSED {
        return Ok(None);
    }
    let (installed, receipt) = recorded(db, CLOSED, &tip.generation)?;
    require(receipt.head == HEAD && installed.command_type == lab_core::operating_policy::INSTALL)?;
    let policy: lab_core::operating_policy::Document =
        serde_json::from_value(installed.payload.clone()).map_err(storage)?;
    let (activate, _) = recorded(db, CLOSED - 1, &tip.generation)?;
    require(
        activate.command_type == "authority.handoff_activate"
            && activate.payload == json!({"activation_sha256":policy.activation_sha256}),
    )?;
    let row = read_entity(
        db,
        &format!("authority_activation:{}", policy.activation_sha256),
    )?
    .ok_or_else(|| storage("missing predecessor calibration activation"))?;
    require(row.kind == "authority_activation" && row.version == 1)?;
    let active: ActivationData = serde_json::from_value(row.data).map_err(storage)?;
    let p = crate::activation::calibration_operating::historical_preparation(
        &active, &activate, private, archives,
    )?;
    require(p.policy == policy && active.activation_id == policy.activation_sha256)?;
    // Revalidate scientific identities and the complete sealed command templates
    // in an ephemeral selection. The active scope and public routes stay separate.
    let historic = scope.clone().with_preparation(p)?;
    let mut commands = Vec::with_capacity(ORDER.len());
    for (i, verb) in ORDER.iter().enumerate() {
        let (c, _) = recorded(db, FIRST + i as u64, &tip.generation)?;
        require(c.command_type == *verb)?;
        historic.check_preparation_command(&c)?;
        commands.push(c);
    }
    Ok(Some(VerifiedPredecessor { commands }))
}

impl VerifiedPredecessor {
    pub(super) fn verify_at(&self, sequence: u64, c: &Envelope) -> Result<bool, LabError> {
        if !(FIRST..=CLOSED).contains(&sequence) {
            return Ok(false);
        }
        require(self.commands.get((sequence - FIRST) as usize) == Some(c))?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn archived_eligibility_is_exact_and_stops_at_the_receipt_boundary() {
        let commands: Vec<_> = ORDER
            .iter()
            .enumerate()
            .map(|(i, verb)| Envelope {
                schema_version: 2,
                command_id: format!("original-{i}"),
                expected_head: None,
                command_type: verb.to_string(),
                preconditions: Default::default(),
                payload: json!({"sample":i}),
            })
            .collect();
        let old = VerifiedPredecessor {
            commands: commands.clone(),
        };
        for (i, c) in commands.iter().enumerate() {
            assert!(old.verify_at(FIRST + i as u64, c).unwrap());
            let mut changed = c.clone();
            changed.command_id = "different".into();
            assert!(old.verify_at(FIRST + i as u64, &changed).is_err());
            assert!(!old.verify_at(CLOSED + 1, c).unwrap());
        }
        assert!(!old.verify_at(FIRST - 1, &commands[0]).unwrap());
        assert!(old.verify_at(CLOSED, &commands[0]).is_err());
    }
}
