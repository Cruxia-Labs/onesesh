//! Explicit one-shot diagnostic for the fixed local checker. This executable
//! cannot activate a Store, consume a start, or acquire any provider credential.
use lab_store::retired_source_checker::FixedRetiredSourceChecker;
use std::collections::BTreeMap;
use std::path::Path;

fn run() -> Result<(), ()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 6 {
        return Err(());
    }
    let mut selected = BTreeMap::new();
    for pair in args.chunks_exact(2) {
        if !matches!(
            pair[0].as_str(),
            "--config" | "--config-sha256" | "--command-sha256"
        ) || selected
            .insert(pair[0].as_str(), pair[1].as_str())
            .is_some()
        {
            return Err(());
        }
    }
    let checker = FixedRetiredSourceChecker::load(
        Path::new(selected.get("--config").ok_or(())?),
        selected.get("--config-sha256").ok_or(())?,
    )
    .map_err(|_| ())?;
    let observed = checker
        .observe(selected.get("--command-sha256").ok_or(())?)
        .map_err(|_| ())?;
    if !observed.is_fresh() {
        return Err(());
    }
    println!(
        "{}",
        serde_json::json!({
            "schema_version": 1,
            "profile": "retired_source_observation_diagnostic_v1",
            "response_sha256": observed.response_sha256(),
            "fresh_at_output_preparation": true,
            "qualification": "read_only_observation",
            "authority_activated": false,
            "dispatch_authorized": false,
            "automatic_retry": false
        })
    );
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("Retired-source observation unavailable; no authority created");
        std::process::exit(2);
    }
}
