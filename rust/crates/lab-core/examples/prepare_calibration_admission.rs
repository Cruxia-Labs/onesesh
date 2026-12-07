//! Prepare and inspect a v2 command from a disposable read-only state snapshot.
//! This utility has no database, network client or effect dispatch capability.
use lab_core::calibration_admission::{Stage, Ticket};
use lab_core::{Entity, LabError, StateReader};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeMap,
    error::Error,
    io::{self, Read},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    generation: String,
    ticket: Ticket,
    stage: String,
    preconditions: BTreeMap<String, u64>,
    entities: BTreeMap<String, Entity>,
}

impl StateReader for Input {
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        let row = self.entities.get(key);
        if row.is_some_and(|row| row.key != key) {
            return Err(LabError::Invalid("entity snapshot key mismatch".into()));
        }
        Ok(row.cloned())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let pinned = std::env::args()
        .nth(1)
        .ok_or("expected the SHA-256 of the selected ticket")?;
    let mut bytes = Vec::new();
    io::stdin().lock().take(1_048_577).read_to_end(&mut bytes)?;
    let input: Input = serde_json::from_value(lab_core::decode_record_json(&bytes)?)?;
    let stage = match input.stage.as_str() {
        "submit" => Stage::Submit,
        "claim" => Stage::Claim,
        "consume_start" => Stage::ConsumeStart,
        _ => return Err("expected submit, claim or consume_start".into()),
    };
    let cmd = input.ticket.prepare(stage, input.preconditions.clone())?;
    let hash = input
        .ticket
        .verify(&pinned, &input.generation, stage, &cmd, &input)?;
    println!(
        "{}",
        json!({"schema":"calibration-admission-preparation/1","command":cmd,"request_hash":hash,
                          "prepared_only":true})
    );
    Ok(())
}
