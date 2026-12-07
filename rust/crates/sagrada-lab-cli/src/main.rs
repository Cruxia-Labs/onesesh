//! An independent file client for the same scientific implementation used by
//! the lab adapter. It has no daemon, database, provider or execution authority.
mod files;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

use sagrada_lab::{self as science, MAX_ARTIFACT_BYTES};
use serde_json::json;

#[derive(Debug)]
pub(crate) struct CliError(&'static str);

impl From<science::Error> for CliError {
    fn from(error: science::Error) -> Self {
        // Native errors may contain terms or other scientific input. Keep those
        // values in the explicit artifact, never diagnostic output.
        Self(match error {
            science::Error::Invalid(_) => "scientific_input_invalid",
            science::Error::Unsupported(_) => "scientific_profile_unsupported",
            science::Error::Verification(_) => "scientific_verification_failed",
            science::Error::Native(_) => "native_operation_rejected",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Evaluate,
    Verify,
    Provenance,
    Reassess,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Evaluate => "evaluate",
            Self::Verify => "verify",
            Self::Provenance => "provenance",
            Self::Reassess => "reassess",
        }
    }
    fn required(self) -> &'static [&'static str] {
        match self {
            Self::Evaluate => &["--history", "--request", "--out"],
            Self::Verify => &["--history", "--request", "--change", "--out"],
            Self::Provenance => &["--history", "--out"],
            Self::Reassess => &["--request", "--out"],
        }
    }
}

struct Arguments {
    action: Action,
    paths: BTreeMap<String, PathBuf>,
}

fn parse_arguments(mut args: impl Iterator<Item = OsString>) -> Result<Arguments, CliError> {
    let action = match args.next().as_deref().and_then(|value| value.to_str()) {
        Some("evaluate") => Action::Evaluate,
        Some("verify") => Action::Verify,
        Some("provenance") => Action::Provenance,
        Some("reassess") => Action::Reassess,
        _ => return Err(CliError("command_required")),
    };
    let mut paths = BTreeMap::new();
    while let Some(key) = args.next() {
        let key = key.to_str().ok_or(CliError("argument_invalid"))?;
        if !action.required().contains(&key) {
            return Err(CliError("argument_unsupported"));
        }
        let path = args.next().ok_or(CliError("argument_value_required"))?;
        if path.is_empty() || paths.insert(key.to_owned(), PathBuf::from(path)).is_some() {
            return Err(CliError("argument_duplicate_or_empty"));
        }
    }
    if paths.len() != action.required().len() {
        return Err(CliError("explicit_input_and_output_paths_required"));
    }
    Ok(Arguments { action, paths })
}

fn read(arguments: &Arguments, name: &str) -> Result<Vec<u8>, CliError> {
    files::read_bounded(&arguments.paths[name], MAX_ARTIFACT_BYTES)
}

fn prepare(arguments: &Arguments) -> Result<Vec<u8>, CliError> {
    Ok(match arguments.action {
        Action::Evaluate => {
            let history = read(arguments, "--history")?;
            let request = science::decode_request(&read(arguments, "--request")?)?;
            let change = science::evaluate_change(&history, &request)?;
            science::encode_change(&change)?
        }
        Action::Verify => {
            let history = read(arguments, "--history")?;
            let request = science::decode_request(&read(arguments, "--request")?)?;
            let change = read(arguments, "--change")?;
            science::encode_verified_change(&science::verify_change(&history, &request, &change)?)?
        }
        Action::Provenance => {
            let history = read(arguments, "--history")?;
            science::encode_provenance(&science::provenance(&history)?)?
        }
        Action::Reassess => {
            let request = science::decode_reassessment_request(&read(arguments, "--request")?)?;
            science::encode_reassessment_report(&science::reassessment(&request)?)?
        }
    })
}

fn run(arguments: Arguments) -> Result<serde_json::Value, CliError> {
    let bytes = prepare(&arguments)?;
    files::publish_new(&arguments.paths["--out"], &bytes, MAX_ARTIFACT_BYTES)?;
    Ok(json!({
        "schema_version": 1,
        "client": "sagrada-lab-cli",
        "operation": arguments.action.name(),
        "output_sha256": science::sha256(&bytes),
        "output_size_bytes": bytes.len(),
        "activation_authorized": false,
    }))
}

fn main() {
    let result = parse_arguments(std::env::args_os().skip(1)).and_then(run);
    match result {
        Ok(receipt) => println!("{receipt}"),
        Err(error) => {
            eprintln!(
                "{}",
                json!({"schema_version":1,"error":error.0,"activation_authorized":false})
            );
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Result<Arguments, CliError> {
        parse_arguments(values.iter().map(OsString::from))
    }

    #[test]
    fn every_command_requires_exact_explicit_paths() {
        for values in [
            vec!["evaluate", "--history", "h", "--request", "r", "--out", "o"],
            vec![
                "verify",
                "--history",
                "h",
                "--request",
                "r",
                "--change",
                "c",
                "--out",
                "o",
            ],
            vec!["provenance", "--history", "h", "--out", "o"],
            vec!["reassess", "--request", "r", "--out", "o"],
        ] {
            assert!(args(&values).is_ok());
        }
        for values in [
            vec![],
            vec!["evaluate", "--history", "h", "--request", "r"],
            vec!["reassess", "--request", "r", "--out", "o", "--out", "p"],
            vec!["reassess", "--request", "r", "--out", "o", "--history", "h"],
            vec!["reassess", "--request", "", "--out", "o"],
            vec!["reassess", "--request"],
        ] {
            assert!(args(&values).is_err());
        }
    }
}
