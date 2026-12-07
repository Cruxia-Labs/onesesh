//! Explicit current-access diagnostic over an already-opened imported Store.
//! It never commits an activation or obtains an execution capability.
use lab_core::LabError;
use lab_store::activation::{ActivationAdmission, FixedOperationalVerifier};
use lab_store::Store;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

fn command_bytes(path: &Path) -> Result<Vec<u8>, ()> {
    if !path.is_absolute() {
        return Err(());
    }
    let mut current = std::path::PathBuf::from("/");
    for part in path.components().skip(1) {
        let std::path::Component::Normal(part) = part else {
            return Err(());
        };
        current.push(part);
        if fs::symlink_metadata(&current)
            .map_err(|_| ())?
            .file_type()
            .is_symlink()
        {
            return Err(());
        }
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ())?;
    let before = file.metadata().map_err(|_| ())?;
    if !before.is_file()
        || before.nlink() != 1
        || before.uid() != unsafe { libc::geteuid() }
        || !matches!(before.mode() & 0o7777, 0o400 | 0o600)
        || before.len() > 1024 * 1024
    {
        return Err(());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    let after = file.metadata().map_err(|_| ())?;
    let named = fs::symlink_metadata(path).map_err(|_| ())?;
    if bytes.len() as u64 != before.len()
        || before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || named.dev() != after.dev()
        || named.ino() != after.ino()
        || named.mode() != after.mode()
    {
        return Err(());
    }
    Ok(bytes)
}
fn run() -> Result<(), ()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 10 {
        return Err(());
    }
    let mut selected = BTreeMap::new();
    for pair in args.chunks_exact(2) {
        if !matches!(
            pair[0].as_str(),
            "--store" | "--generation" | "--command" | "--config" | "--operation"
        ) || selected
            .insert(pair[0].as_str(), pair[1].as_str())
            .is_some()
        {
            return Err(());
        }
    }
    let operation = *selected.get("--operation").ok_or(())?;
    if !matches!(operation, "observe" | "verify") {
        return Err(());
    }
    let command = lab_core::decode_envelope(&command_bytes(Path::new(
        selected.get("--command").ok_or(())?,
    ))?)
    .map_err(|_| ())?;
    let store = Store::open(
        Path::new(selected.get("--store").ok_or(())?),
        selected.get("--generation").ok_or(())?,
    )
    .map_err(|_| ())?;
    let before = store.info().map_err(|_| ())?;
    let detail = match store.activation_admission(&command).map_err(|_| ())? {
        ActivationAdmission::Retained(receipt) => {
            serde_json::json!({"status":"retained_receipt","receipt_sequence":receipt.sequence,
            "request_sha256":receipt.request_hash,"checker_invoked":false})
        }
        ActivationAdmission::Pending(snapshot) => {
            let verifier =
                FixedOperationalVerifier::load(Path::new(selected.get("--config").ok_or(())?))
                    .map_err(|_| ())?;
            if verifier.profile() != "fixed_linux_retirement_checker_v1" {
                return Err(());
            }
            if operation == "observe" {
                let observed = snapshot.observe_current_access(&verifier).map_err(|_| ())?;
                if !observed.is_fresh() {
                    return Err(());
                }
                serde_json::json!({"status":"current_access_observed","response_sha256":observed.response_sha256(),
                    "fresh_at_output_preparation":true,"checker_invoked":true})
            } else {
                match snapshot.verify(&verifier) {
                    Err(LabError::Conflict(reason)) if reason=="current Linux access verified; production custody, historical liability and target mapping remain unqualified" =>
                        serde_json::json!({"status":"production_activation_unqualified","current_access_observed":true,"checker_invoked":true}),
                    _=>return Err(()),
                }
            }
        }
    };
    if store.info().map_err(|_| ())? != before {
        return Err(());
    }
    println!(
        "{}",
        serde_json::json!({"schema_version":1,"profile":"operational_current_access_diagnostic_v1",
        "detail":detail,"authority_state_unchanged":true,"authority_activated":false,"dispatch_authorized":false,"automatic_retry":false})
    );
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("Current-access verification unavailable; no authority created");
        std::process::exit(2);
    }
}
