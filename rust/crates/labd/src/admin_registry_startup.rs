//! Explicit administrative-only startup selection. No adapter, credential FD,
//! fallback profile, Store mutation or automatic resume is selected here.
use lab_core::LabError;
use lab_store::admin_registry_source::{AdministrativeSelection, LoadedAdministrativeSource};
use std::{collections::BTreeMap, net::SocketAddr, path::Path};

pub const MODE: &str = "serve-administrative-registry-v1";
const KEYS: [&str; 5] = ["--db", "--generation", "--token-file", "--listen", "--activation-config"];
const ACTIVATION_ENVIRONMENT: [&str; 4] = ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "NOTIFY_SOCKET"];

fn refused() -> LabError {
    LabError::Invalid("administrative registry startup selection refused".into())
}

/// Validate the entire flag family before opening any input. The five values
/// assert the fixed loader selection; they cannot select a source or an adapter.
pub fn selected(mode: &str, fields: &BTreeMap<String, String>) -> Result<bool, LabError> {
    if mode != MODE { return Ok(false); }
    if fields.len() != KEYS.len() || KEYS.iter().any(|key| !fields.contains_key(*key)) {
        return Err(refused());
    }
    lab_core::validate_id(&fields["--generation"]).map_err(|_| refused())?;
    if ["--db", "--token-file", "--activation-config"].iter()
        .any(|key| !Path::new(&fields[*key]).is_absolute()) {
        return Err(refused());
    }
    let address: SocketAddr = fields["--listen"].parse().map_err(|_| refused())?;
    if !address.ip().is_loopback() || address.port() == 0
        || address.to_string() != fields["--listen"] {
        return Err(refused());
    }
    Ok(true)
}

fn check_activation_presence(present: [bool; 4]) -> Result<(), LabError> {
    if present.into_iter().any(|value| value) { return Err(refused()); }
    Ok(())
}

/// This profile has no inherited SDK/TLS/credential roles and no notify role.
/// Do not adopt, close, relabel or replace an unused inherited descriptor.
pub fn refuse_unused_activation() -> Result<(), LabError> {
    check_activation_presence(ACTIVATION_ENVIRONMENT.map(|key| std::env::var_os(key).is_some()))
}

pub fn match_selection(
    fields: &BTreeMap<String, String>, selection: &AdministrativeSelection,
) -> Result<(), LabError> {
    if !selected(MODE, fields)?
        || selection.database.to_str() != Some(fields["--db"].as_str())
        || selection.generation != fields["--generation"]
        || selection.token_file.to_str() != Some(fields["--token-file"].as_str())
        || selection.listen.to_string() != fields["--listen"]
        || selection.operational_config.to_str() != Some(fields["--activation-config"].as_str()) {
        return Err(refused());
    }
    Ok(())
}

/// Only the fixed physical loader can produce this value. It independently
/// checks the real process/unit argv. No public JSON-to-source constructor is
/// introduced by the daemon. Main invokes this before Tokio/private inputs.
pub fn inspect_selected(fields: &BTreeMap<String, String>) -> Result<LoadedAdministrativeSource, LabError> {
    selected(MODE, fields)?;
    refuse_unused_activation()?;
    let loaded = LoadedAdministrativeSource::inspect_selected()?;
    match_selection(fields, loaded.selection())?;
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("--db".into(), "/generated/existing/lab.db".into()),
            ("--generation".into(), "generated".into()),
            ("--token-file".into(), "/generated/owner-token".into()),
            ("--listen".into(), "127.0.0.1:8765".into()),
            ("--activation-config".into(), "/generated/operational.json".into()),
        ])
    }
    fn selection() -> AdministrativeSelection {
        AdministrativeSelection {
            database: "/generated/existing/lab.db".into(), generation: "generated".into(),
            token_file: "/generated/owner-token".into(), listen: "127.0.0.1:8765".parse().unwrap(),
            operational_config: "/generated/operational.json".into(),
        }
    }

    #[test]
    fn explicit_mode_has_a_closed_flag_family_before_adapter_input_access() {
        assert!(!selected("serve", &fields()).unwrap());
        assert!(selected(MODE, &fields()).unwrap());
        for key in ["--tiny-config", "--provider-config", "--handoff-config", "--exposure-config",
            "--sandbox-worker-config", "--worker-tls-config", "--sandbox-systemd-startup",
            "--sandbox-systemd-administrative-selector", "--sandbox-enrollment-command-file",
            "--sandbox-enrollment-command-sha256", "--provisioning-systemd-startup", "--plan-file"] {
            let mut mixed = fields(); mixed.insert(key.into(), "/must-not-open/private-input".into());
            assert!(selected(MODE, &mixed).is_err(), "{key}");
        }
        for key in KEYS {
            let mut missing = fields(); missing.remove(key);
            assert!(selected(MODE, &missing).is_err(), "{key}");
        }
    }

    #[test]
    fn every_asserted_value_must_equal_the_fixed_loader_selection() {
        match_selection(&fields(), &selection()).unwrap();
        for (key, value) in [("--db", "/generated/another/lab.db"), ("--generation", "another"),
            ("--token-file", "/generated/another-token"), ("--listen", "127.0.0.1:8766"),
            ("--activation-config", "/generated/another-operational.json")] {
            let mut changed = fields(); changed.insert(key.into(), value.into());
            assert!(match_selection(&changed, &selection()).is_err(), "{key}");
        }
    }

    #[test]
    fn no_unused_activation_or_nonliteral_listener_is_adopted() {
        check_activation_presence([false; 4]).unwrap();
        for index in 0..4 {
            let mut present = [false; 4]; present[index] = true;
            assert!(check_activation_presence(present).is_err());
        }
        for value in ["localhost:8765", "0.0.0.0:8765", "127.0.0.1:0", "127.0.0.1:08765"] {
            let mut changed = fields(); changed.insert("--listen".into(), value.into());
            assert!(selected(MODE, &changed).is_err());
        }
    }
}
