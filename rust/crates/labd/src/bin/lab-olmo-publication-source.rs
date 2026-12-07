//! Read a published manifest for the importer or a stopped attempt for reconciliation.
#[cfg(target_os="linux")]
use std::path::Path;

#[cfg(target_os="linux")]
const DATABASE: &str = "/var/lib/research-lab-rust-2881/state/lab.sqlite3";
#[cfg(target_os="linux")]
const GENERATION: &str = "rust-paused-authority-2881";

#[cfg(target_os="linux")]
fn main() -> std::process::ExitCode {
    let mut args = std::env::args().skip(1);
    let first = args.next();
    let (attempt, mode) = match (first.as_deref(), args.next(), args.next()) {
        (Some("--stopped"), Some(attempt), None) => (attempt, "stopped"),
        (Some("--pending"), Some(attempt), None) => (attempt, "pending"),
        (Some(attempt), None, None) if !attempt.starts_with("--") => (attempt.to_owned(), "published"),
        _ => {
            eprintln!("Usage: lab-olmo-publication-source [--stopped|--pending] ATTEMPT_ID");
            return std::process::ExitCode::FAILURE;
        }
    };
    if lab_core::validate_id(&attempt).is_err() {
        return std::process::ExitCode::FAILURE;
    }
    let database = Path::new(DATABASE);
    let result = if mode == "pending" {
        lab_store::Store::read_olmo_pending_registry_evidence(database, GENERATION, &attempt)
            .map(|proof| serde_json::json!({"attempt_id":attempt, "pending_publication_readback":proof}))
    } else if mode == "stopped" {
        lab_store::Store::read_olmo_stopped_registry_source(database, GENERATION, &attempt)
            .map(|proof| serde_json::json!({"attempt_id":attempt, "stopped":proof}))
    } else {
        lab_store::Store::read_olmo_published_registry_source(database, GENERATION, &attempt)
            .map(|publication| serde_json::json!({"attempt_id":attempt, "publication":publication}))
    };
    match result {
        Ok(record) => {
            println!("{record}");
            std::process::ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("The selected authority could not verify the requested attempt evidence");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os="linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("Canonical Linux publication authority required");
    std::process::ExitCode::FAILURE
}
