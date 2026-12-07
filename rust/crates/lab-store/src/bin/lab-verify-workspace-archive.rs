#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use lab_store::{existing_host::physical_capacity::Profile, provider_workspace::archive};
    use std::{fs::File, io::Read, path::Path};

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [archive_root, candidate_geometry] = args.as_slice() else {
        return Err("usage: lab-verify-workspace-archive ARCHIVE_ROOT CANDIDATE_GEOMETRY".into());
    };
    let mut raw = Vec::new();
    File::open(candidate_geometry)?.take(65537).read_to_end(&mut raw)?;
    if raw.len() > 65536 {
        return Err("geometry exceeds 64 KiB".into());
    }
    let profile: Profile = serde_json::from_value(lab_core::decode_record_json(&raw)?)?;
    profile.bounds()?;
    let selection = profile.provider_workspaces.retired_archive.as_ref()
        .ok_or("geometry lacks an archive selection")?;
    archive::verify_profile_selection(Path::new(archive_root), &profile.generation, selection,
        &profile.provider_workspaces.source_bound_profile)?;
    println!("{}", serde_json::json!({
        "manifest_sha256": selection.manifest_sha256,
        "verified_slots": selection.slots.len(),
        "allocated": selection.allocated,
        "host_state_changed": false,
    }));
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("workspace archive verification requires Linux");
    std::process::exit(1);
}
