//! Offline handoff projection. The root parent selects the file descriptors
//! and executes this reader under the enrolled service identity.
#[cfg(target_os = "linux")]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use lab_store::replacement_storage::{
        inspect_olmo_cpu_storage_cut, ForwardDiskCheckpoint, PausedDiskEnrollment,
    };
    use serde::Deserialize;
    use std::io::{Read, Write};
    use std::os::{fd::AsFd, unix::net::UnixStream};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        schema: String,
        storage: PausedDiskEnrollment,
        checkpoint: ForwardDiskCheckpoint,
        #[serde(rename = "journal")]
        _journal: std::path::PathBuf,
    }
    let args: Vec<_> = std::env::args().collect();
    let mut raw = Vec::new();
    std::io::stdin().take(65_537).read_to_end(&mut raw)?;
    if raw.len() > 65_536 || args.len() != 2 || sagrada_lab::sha256(&raw) != args[1] {
        return Err("incorrect storage enrollment".into());
    }
    let cfg: Config = serde_json::from_slice(&raw)?;
    if cfg.schema != "olmo-offline-gpu-snapshot/1"
        || cfg.storage.owner_uid == 0
        || cfg.storage.owner_uid != unsafe { libc::geteuid() }
        || cfg.storage.owner_gid != unsafe { libc::getegid() }
    {
        return Err("incorrect storage reader principal".into());
    }
    let mut output = UnixStream::from(std::io::stdout().as_fd().try_clone_to_owned()?);
    output.peer_addr()?;
    let cut = inspect_olmo_cpu_storage_cut(&cfg.storage, &cfg.checkpoint)?;
    output.write_all(&serde_json::to_vec(&cut)?)?;
    Ok(())
}

fn main() {
    #[cfg(target_os = "linux")]
    if run().is_ok() {
        return;
    }
    eprintln!("Stopped storage checkpoint unavailable.");
    std::process::exit(1);
}
