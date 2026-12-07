//! Pure capacity-journal compiler. This executable cannot publish a journal,
//! initialize capacity, open a Store, observe a live identity or authorize work.
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_store::{existing_host::physical_capacity::Profile, provider_release, provider_workspace::revision};
use std::{collections::BTreeMap, fs::{self, File, Metadata, OpenOptions}, io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt}, path::{Component, Path, PathBuf}};

const PROFILE_LIMIT: usize = 65536;
const JOURNAL_LIMIT: usize = 4096 + 64 * 65;
const PROVIDER_SELECTION: [(&str, &str, usize); 3] = [
    ("--sender-config", "--sender-config-sha256", provider_release::MAX_CONFIG),
    ("--provider-instrument", "--provider-instrument-sha256", PROFILE_LIMIT),
    ("--paid-enrollment", "--paid-enrollment-sha256", PROFILE_LIMIT),
];
const USAGE: &str = "lab-capacity-prepare prepare --codec legacy|mapped-v2 \
--old-profile /absolute/file --old-profile-sha256 HASH \
--new-profile /absolute/file --new-profile-sha256 HASH \
--old-journal /absolute/file --old-journal-sha256 HASH [--layout-sha256 HASH] [--successor-release-sha256 HASH]
\
[--predecessor-sender-sha256 HASH --successor-sender-sha256 HASH] [--retired-archive-sha256 HASH]\n\
For a sender cutover, also pass the pinned --sender-config, --provider-instrument and --paid-enrollment files and their --NAME-sha256 digests.\n\
Reads pinned metadata only. Emits candidate bytes and a non-authoritative report.\n\
Never stages, promotes, initializes, retries, opens a Store or grants authority.";

type Error = &'static str;
type Arguments = BTreeMap<String, String>;

fn parse(args: &[String]) -> Result<Arguments, Error> {
    if args.first().map(String::as_str) != Some("prepare") || (args.len() - 1) % 2 != 0 {
        return Err("closed arguments required");
    }
    let mut fields = BTreeMap::new();
    let permitted = ["--codec", "--old-profile", "--old-profile-sha256", "--new-profile",
        "--new-profile-sha256", "--old-journal", "--old-journal-sha256", "--layout-sha256", "--successor-release-sha256",
        "--predecessor-sender-sha256", "--successor-sender-sha256", "--retired-archive-sha256"];
    for pair in args[1..].chunks_exact(2) {
        let provider_input = PROVIDER_SELECTION.iter().any(
            |(path, digest, _)| pair[0] == *path || pair[0] == *digest,
        );
        if (!permitted.contains(&pair[0].as_str()) && !provider_input)
            || fields.insert(pair[0].clone(), pair[1].clone()).is_some() {
            return Err("unknown or duplicate argument");
        }
    }
    if fields.len() < 7 || permitted[..7].iter().any(|key| !fields.contains_key(*key)) {
        return Err("missing argument");
    }
    let old_sender = fields.contains_key("--predecessor-sender-sha256");
    let new_sender = fields.contains_key("--successor-sender-sha256");
    if old_sender != new_sender || (old_sender && fields.contains_key("--successor-release-sha256")) {
        return Err("sender transition requires both pins and a separate daemon revision");
    }
    if fields.contains_key("--retired-archive-sha256")
        && (!fields.contains_key("--successor-release-sha256") || fields["--codec"] != "mapped-v2") {
        return Err("archive selection requires a mapped release successor");
    }
    let selection_fields = PROVIDER_SELECTION.iter().flat_map(|(path, digest, _)| [path, digest])
        .filter(|key| fields.contains_key(**key)).count();
    if selection_fields != 0 && (selection_fields != PROVIDER_SELECTION.len() * 2 || !old_sender) {
        return Err("cutover selection requires all six pins and a sender transition");
    }
    match fields["--codec"].as_str() {
        "legacy" if !old_sender && !fields.contains_key("--layout-sha256") && !fields.contains_key("--successor-release-sha256") => {},
        "mapped-v2" if fields.contains_key("--layout-sha256") => {},
        _ => return Err("codec and layout selection differ"),
    }
    for (key, value) in &fields {
        if key.ends_with("sha256") {
            lab_core::validate_digest(value).map_err(|_| "invalid digest")?;
        } else if key != "--codec" && (!Path::new(value).is_absolute()
            || Path::new(value).components().any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))) {
            return Err("absolute non-traversing path required");
        }
    }
    Ok(fields)
}

fn stamp(m: &Metadata) -> (u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64) {
    (m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())
}
fn ancestry(path: &Path) -> Result<Vec<(PathBuf,(u64,u64,u32,u32,u32))>, Error> {
    let mut rows = Vec::new();
    let mut current = PathBuf::new();
    for component in path.parent().ok_or("parent required")?.components() {
        current.push(component);
        let m = fs::symlink_metadata(&current).map_err(|_| "input ancestry unavailable")?;
        let sticky_root = m.uid() == 0 && m.mode() & 0o7777 == 0o1777;
        if !m.is_dir() || m.file_type().is_symlink() || (m.uid() != 0 && m.uid() != unsafe { libc::geteuid() })
            || (m.mode() & 0o022 != 0 && !sticky_root) {
            return Err("input ancestry differs");
        }
        rows.push((current.clone(),(m.dev(),m.ino(),m.uid(),m.gid(),m.mode())));
    }
    Ok(rows)
}
fn read_pin(path: &Path, digest: &str, limit: usize) -> Result<Vec<u8>, Error> {
    let parents = ancestry(path)?;
    let file: File = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path).map_err(|_| "input unavailable")?;
    let before = file.metadata().map_err(|_| "input unavailable")?;
    if !before.is_file() || before.nlink() != 1 || before.mode() & 0o022 != 0
        || (before.uid() != 0 && before.uid() != unsafe { libc::geteuid() })
        || before.len() == 0 || before.len() > limit as u64 {
        return Err("input custody or bound differs");
    }
    let mut raw = Vec::new();
    (&file).take(limit as u64 + 1).read_to_end(&mut raw).map_err(|_| "input read refused")?;
    if raw.len() != before.len() as usize || sagrada_lab::sha256(&raw) != digest
        || stamp(&before) != stamp(&file.metadata().map_err(|_| "input changed")?)
        || stamp(&before) != stamp(&fs::symlink_metadata(path).map_err(|_| "input changed")?)
        || parents != ancestry(path)? {
        return Err("input identity or bytes differ");
    }
    Ok(raw)
}
fn profile(raw: &[u8]) -> Result<Profile, Error> {
    let value: Profile = serde_json::from_slice(raw).map_err(|_| "invalid typed geometry")?;
    let canonical = lab_core::canonical_record_bytes(
        &serde_json::to_value(&value).map_err(|_| "invalid geometry encoding")?
    ).map_err(|_| "invalid geometry encoding")?;
    if canonical != raw { return Err("canonical geometry required"); }
    Ok(value)
}
fn compile(fields: &Arguments) -> Result<Vec<u8>, Error> {
    let old = read_pin(Path::new(&fields["--old-profile"]), &fields["--old-profile-sha256"], PROFILE_LIMIT)?;
    let new = read_pin(Path::new(&fields["--new-profile"]), &fields["--new-profile-sha256"], PROFILE_LIMIT)?;
    let journal = read_pin(Path::new(&fields["--old-journal"]), &fields["--old-journal-sha256"], JOURNAL_LIMIT)?;
    let old_profile = profile(&old)?;
    let new_profile = profile(&new)?;
    let layout = fields.get("--layout-sha256").map(String::as_str);
    let selection = if fields.contains_key("--sender-config") {
        let [config, instrument, enrollment] = PROVIDER_SELECTION.map(|(path, digest, limit)| {
            read_pin(Path::new(&fields[path]), &fields[digest], limit)
        });
        let (config, instrument, enrollment) = (config?, instrument?, enrollment?);
        let instrument = lab_core::provider::decode_instrument(&instrument)
            .map_err(|_| "provider instrument refused")?.ok_or("bridge instrument required")?;
        let enrollment: lab_core::reserved_paid::EnrollmentDocument =
            serde_json::from_value(lab_core::decode_record_json(&enrollment)
                .map_err(|_| "paid enrollment decoding refused")?)
                .map_err(|_| "paid enrollment fields refused")?;
        let release = provider_release::live_selection_release(&config, &new_profile, &instrument, &enrollment)
            .map_err(|_| "cutover provider selection refused")?;
        Some((release, serde_json::json!({
            "sender_config_sha256":fields["--sender-config-sha256"],
            "instrument_sha256":fields["--provider-instrument-sha256"],
            "enrollment_sha256":fields["--paid-enrollment-sha256"],
        })))
    } else {
        None
    };
    let prepared = match (
        fields.get("--successor-release-sha256"),
        fields.get("--predecessor-sender-sha256").zip(fields.get("--successor-sender-sha256")),
    ) {
        (None, Some((before, after))) if old_profile.provider_workspaces.source_bound_profile != new_profile.provider_workspaces.source_bound_profile => {
            let (release, _) = selection.as_ref().ok_or("workspace source transition requires pinned sender selection")?;
            revision::prepare_kimi_sender_successor(&journal, &old_profile, &new_profile, layout.ok_or("missing layout")?, before, after, release)
        }
        (None, Some((before, after))) => revision::prepare_sender_successor(
            &journal, &old_profile, &new_profile, layout.ok_or("missing layout")?, before, after,
        ),
        (Some(release), None) if fields.contains_key("--retired-archive-sha256") => {
            if new_profile.provider_workspaces.retired_archive.as_ref().map(|archive| archive.manifest_sha256.as_str())
                != fields.get("--retired-archive-sha256").map(String::as_str)
            {
                return Err("archive selection digest differs");
            }
            revision::prepare_archived_release_successor(
                &journal, &old_profile, &new_profile, layout.ok_or("missing layout")?, release,
            )
        }
        (Some(release), None) => revision::prepare_release_successor(
            &journal, &old_profile, &new_profile, layout.ok_or("missing layout")?, release,
        ),
        (None, None) => revision::prepare(&journal, &old_profile, &new_profile, layout),
        (Some(_), Some(_)) => return Err("mixed release transition"),
    }.map_err(|_| "journal preparation refused")?;
    let mut output = serde_json::json!({"schema_version":1,
        "profile":"provider_workspace_revision_compilation_v1",
        "inputs":{
            "old_profile":{"sha256":sagrada_lab::sha256(&old),"bytes":old.len()},
            "new_profile":{"sha256":sagrada_lab::sha256(&new),"bytes":new.len()},
            "old_journal":{"sha256":sagrada_lab::sha256(&journal),"bytes":journal.len()}},
        "report":prepared.report,"journal_base64":STANDARD.encode(prepared.journal_bytes),
        "store_opened":false,"filesystem_mutated":false,"execution_authority":false});
    if let Some((_, selection)) = selection {
        output["profile"] = "provider_workspace_sender_cutover_compilation_v2".into();
        output["provider_selection"] = selection;
    }
    let raw = lab_core::canonical_record_bytes(&output).map_err(|_| "output encoding refused")?;
    if raw.len() > 32768 { return Err("output bound"); }
    Ok(raw)
}
#[path="capacity_archive_extension/mod.rs"]
mod archive_extension;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--help"] { println!("{USAGE}"); return; }
    let output = if args.first().map(String::as_str) == Some("extend-archive") {
        archive_extension::run(&args[1..])
    } else {
        parse(&args).and_then(|fields| compile(&fields))
    };
    match output {
        Ok(raw) => println!("{}", String::from_utf8(raw).expect("canonical JSON is UTF-8")),
        Err(reason) => { eprintln!("capacity preparation refused: {reason}"); std::process::exit(2); },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    fn args() -> Vec<String> {
        ["prepare","--codec","mapped-v2","--old-profile","/source/old.json","--old-profile-sha256",&"a".repeat(64),
            "--new-profile","/source/new.json","--new-profile-sha256",&"b".repeat(64),
            "--old-journal","/source/journal","--old-journal-sha256",&"c".repeat(64),"--layout-sha256",&"d".repeat(64)]
            .into_iter().map(str::to_owned).collect()
    }
    #[test]
    fn arguments_are_closed_and_codec_is_explicit() {
        assert!(parse(&args()).is_ok());
        assert!(parse(&[]).is_err());
        for extra in [vec!["--codec","legacy"],vec!["--execute","yes"],vec!["--new-field","anything"]] {
            let mut changed = args(); changed.extend(extra.into_iter().map(str::to_owned)); assert!(parse(&changed).is_err());
        }
        let mut changed = args(); changed[2] = "legacy".into(); assert!(parse(&changed).is_err());
        changed = args(); changed[4] = "/source/../old.json".into(); assert!(parse(&changed).is_err());
    }
    #[test]
    fn pinned_reader_rejects_symlinks_hardlinks_wrong_bytes_and_bounds() {
        let folder = tempfile::tempdir().unwrap(); let folder = folder.path().canonicalize().unwrap();
        let path = folder.join("metadata"); let raw = b"bounded metadata";
        fs::write(&path,raw).unwrap(); fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
        let digest = sagrada_lab::sha256(raw);
        assert_eq!(read_pin(&path,&digest,64).unwrap(),raw);
        assert!(read_pin(&path,&"0".repeat(64),64).is_err()); assert!(read_pin(&path,&digest,1).is_err());
        let alias = folder.join("alias"); symlink(&path,&alias).unwrap(); assert!(read_pin(&alias,&digest,64).is_err());
        let hard = folder.join("hard"); fs::hard_link(&path,&hard).unwrap(); assert!(read_pin(&path,&digest,64).is_err());
    }
}
