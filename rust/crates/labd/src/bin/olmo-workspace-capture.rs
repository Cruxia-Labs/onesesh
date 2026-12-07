//! One-shot stopped-store reader. Only the enrolled private Unix socket can receive its result.
#[cfg(target_os = "linux")]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use lab_store::replacement_storage::workspace_capture::{capture, CaptureConfig};
    use std::io::{Read, Write};
    use std::os::{fd::AsFd, unix::net::UnixStream};

    let args: Vec<_> = std::env::args().collect();
    let mut output = UnixStream::from(std::io::stdout().as_fd().try_clone_to_owned()?);
    if !output.peer_addr()?.is_unnamed() {
        return Err("expected inherited private socket".into());
    }
    let mut raw = Vec::new();
    std::io::stdin().take(65_537).read_to_end(&mut raw)?;
    if args.len() != 2 || raw.len() > 65_536 || sagrada_lab::sha256(&raw) != args[1] {
        return Err("incorrect capture enrollment".into());
    }
    let cfg: CaptureConfig = serde_json::from_slice(&raw)?;
    let result = serde_json::to_vec(&capture(&cfg)?)?;
    if result.len() > 1 << 20 {
        return Err("private capture exceeds limit".into());
    }
    output.write_all(&result)?;
    Ok(())
}

fn main() {
    #[cfg(target_os = "linux")]
    if run().is_ok() {
        return;
    }
    eprintln!("Sealed workspace capture unavailable.");
    std::process::exit(1);
}
