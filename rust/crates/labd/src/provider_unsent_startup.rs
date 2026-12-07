//! Explicit offline mode. It opens no listener or provider transport.
use lab_core::LabError;
use std::collections::BTreeMap;

pub const MODE: &str = "close-provider-unsent-v1";
pub const PROOF_FILE: &str = "--provider-unsent-proof";
pub const CORRECTION_MODE: &str = "correct-provider-collection-v1";
pub const CORRECTION_DIR: &str = "--provider-correction-dir";

pub fn is_mode(mode: &str) -> bool {
    matches!(mode, MODE | CORRECTION_MODE)
}

pub fn validate(mode: &str, fields: &BTreeMap<String, String>) -> Result<(), LabError> {
    if is_mode(mode) {
        let selected = if mode == MODE { PROOF_FILE } else { CORRECTION_DIR };
        if fields.len() != 3 || ["--db", "--generation", selected].iter().any(|key| !fields.contains_key(*key)) {
            return Err(LabError::Invalid("offline provider operation requires only db, generation and its proof".into()));
        }
    } else if fields.contains_key(PROOF_FILE) || fields.contains_key(CORRECTION_DIR) {
        return Err(LabError::Invalid("provider proof is offline-only".into()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn run(mode: &str, fields: &BTreeMap<String, String>) -> Result<String, LabError> {
    use std::{io::Read, path::Path};
    validate(mode, fields)?;
    let mut raw = Vec::new();
    std::io::stdin().lock().take(8193).read_to_end(&mut raw)
        .map_err(|_| LabError::Storage("unsent closure envelope could not be read".into()))?;
    if raw.is_empty() || raw.len() > 8192 {
        return Err(LabError::Invalid("unsent closure envelope outside size bound".into()));
    }
    let value = lab_core::decode_record_json(&raw)?;
    let command: lab_core::Envelope = serde_json::from_value(value)
        .map_err(|_| LabError::Invalid("unsent closure envelope malformed".into()))?;
    lab_core::validate_envelope(&command)?;
    if mode == MODE {
        lab_core::provider::cancel_unsent_request(&command)?;
    } else {
        lab_core::provider::correct_collection_request(&command)?;
    }
    let mut store = lab_store::Store::open(Path::new(&fields["--db"]), &fields["--generation"])?;
    let receipt = if mode == MODE {
        store.close_provider_unsent(&command, Path::new(&fields[PROOF_FILE]))?
    } else {
        store.correct_provider_collection(&command, Path::new(&fields[CORRECTION_DIR]))?
    };
    serde_json::to_string(&receipt).map_err(|_| LabError::Storage("unsent closure receipt encoding".into()))
}

#[cfg(not(target_os = "linux"))]
pub fn run(_: &str, _: &BTreeMap<String, String>) -> Result<String, LabError> {
    Err(LabError::Invalid("unsent closure requires Linux".into()))
}
