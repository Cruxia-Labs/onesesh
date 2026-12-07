//! Explicit archive-extension CLI. All documents are immutable local inputs.
use super::{profile, read_pin, Arguments, Error, JOURNAL_LIMIT, PROFILE_LIMIT};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_store::provider_workspace::revision::archive_extension;
use std::path::{Component, Path};

pub(super) fn run(args: &[String]) -> Result<Vec<u8>, Error> {
    let docs = [
        ("old-profile", PROFILE_LIMIT), ("new-profile", PROFILE_LIMIT),
        ("old-journal", JOURNAL_LIMIT), ("old-manifest", PROFILE_LIMIT),
        ("new-manifest", PROFILE_LIMIT), ("closure-observation", PROFILE_LIMIT),
    ];
    if args.len() != 2 * (docs.len() * 2 + 1) { return Err("exact extension inputs required"); }
    let mut fields = Arguments::new();
    for p in args.chunks_exact(2) {
        if fields.insert(p[0].clone(), p[1].clone()).is_some() { return Err("duplicate extension argument"); }
    }
    let layout = fields.get("--layout-sha256").ok_or("layout required")?;
    lab_core::validate_digest(layout).map_err(|_|"invalid layout digest")?;
    let mut pins = serde_json::Map::new();
    let mut read = |(name, limit): (&str, usize)| -> Result<Vec<u8>, Error> {
        let path = Path::new(fields.get(&format!("--{name}")).ok_or("missing extension input path")?);
        let pin = fields.get(&format!("--{name}-sha256")).ok_or("missing extension digest")?;
        lab_core::validate_digest(pin).map_err(|_|"invalid extension digest")?;
        if !path.is_absolute() || path.components().any(|c|!matches!(c, Component::RootDir|Component::Normal(_))) {
            return Err("invalid extension input path");
        }
        let raw = read_pin(path, pin, limit)?;
        pins.insert(name.into(), serde_json::json!({"sha256":pin,"bytes":raw.len()}));
        Ok(raw)
    };
    let [old,new,journal,previous,next,observation] = docs.map(&mut read);
    let (old,new) = (profile(&old?)?,profile(&new?)?);
    let compiled = archive_extension::prepare(&journal?,&old,&new,layout,&previous?,&next?,&observation?)
        .map_err(|_|"terminal archive extension refused")?;
    let bounds = new.bounds().map_err(|_|"successor bounds invalid")?;
    let out = serde_json::json!({
        "profile":"provider_terminal_workspace_extension_compilation_v1",
        "inputs":pins,"layout_sha256":layout,"report":compiled.report,
        "journal_base64":STANDARD.encode(compiled.journal_bytes),
        "required_primary":bounds.conservative_primary_headroom,"required_worker":bounds.conservative_journal_headroom,
        "execution_authority":false,"filesystem_mutated":false,"store_opened":false,"physical_archive_verified":false,
    });
    lab_core::canonical_record_bytes(&out).map_err(|_|"extension output encoding")
}
