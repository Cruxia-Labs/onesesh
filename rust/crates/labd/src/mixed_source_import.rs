//! Exact offline mixed source bank import. No listener or provider is constructed.
use lab_core::LabError;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema_version: u32,
    profile: String,
    sender: Pin,
    selection: Pin,
    object_root: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema_version: u32,
    profile: String,
    objects: BTreeMap<String, Reference>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    sha256: String,
    size_bytes: u64,
}
fn bad() -> LabError {
    LabError::Invalid("mixed source import input refused".into())
}
fn read(pin: &Pin, max: usize) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(&pin.sha256)?;
    if !pin.path.is_absolute() {
        return Err(bad());
    }
    let raw = crate::worker_tls::private_read(&pin.path, max, false).map_err(|_| bad())?;
    if sagrada_lab::sha256(&raw) != pin.sha256 {
        return Err(bad());
    }
    Ok(raw)
}
fn prepare(
    plan_raw: &[u8],
) -> Result<lab_store::mixed_source_import::PreparedMixedSourceBank, LabError> {
    let plan: Plan =
        serde_json::from_value(lab_core::decode_record_json(plan_raw)?).map_err(|_| bad())?;
    if plan.schema_version != 1
        || plan.profile != "mixed_source_bank_import_plan_v1"
        || !plan.object_root.is_absolute()
    {
        return Err(bad());
    }
    let sender = read(&plan.sender, 131072)?;
    let selection = read(&plan.selection, 16384)?;
    let selected: Selection =
        serde_json::from_value(lab_core::decode_record_json(&selection)?).map_err(|_| bad())?;
    if selected.schema_version != 1
        || selected.profile != "fixed_mixed_tiny_source_archive_v1"
        || selected.objects.len() > 64
    {
        return Err(bad());
    }
    let mut values = BTreeMap::new();
    let mut total = 0u64;
    for reference in selected.objects.values() {
        lab_core::validate_digest(&reference.sha256)?;
        if values.contains_key(&reference.sha256) {
            continue;
        }
        total = total.checked_add(reference.size_bytes).ok_or_else(bad)?;
        if reference.size_bytes == 0 || total > 4 * 1024 * 1024 {
            return Err(bad());
        }
        let raw = read(
            &Pin {
                path: plan.object_root.join(&reference.sha256),
                sha256: reference.sha256.clone(),
            },
            reference.size_bytes as usize,
        )?;
        if raw.len() as u64 != reference.size_bytes {
            return Err(bad());
        }
        values.insert(reference.sha256.clone(), raw);
    }
    lab_store::mixed_source_import::PreparedMixedSourceBank::verify(
        sender,
        selection,
        values,
        unsafe { libc::geteuid() },
    )
}
pub fn run(fields: &BTreeMap<String, String>) -> Result<serde_json::Value, LabError> {
    crate::archive_maintenance::validate_selection(
        crate::archive_maintenance::IMPORT_MODE,
        fields,
    )?;
    if ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"]
        .iter()
        .any(|k| std::env::var_os(k).is_some())
    {
        return Err(bad());
    }
    let raw = read(
        &Pin {
            path: PathBuf::from(&fields["--plan-file"]),
            sha256: fields["--plan-sha256"].clone(),
        },
        65536,
    )?;
    // All selected originals verified before Store opening or archive publication.
    let bank = prepare(&raw)?;
    let mut store = lab_store::Store::open(Path::new(&fields["--db"]), &fields["--generation"])?;
    let mut expected = store.info()?;
    expected.head = fields["--expected-head"].clone();
    expected.sequence = fields["--expected-sequence"].parse().map_err(|_| bad())?;
    store.import_mixed_source_bank_v1(&expected, bank)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_import_rejects_untyped_plan_before_store_access() {
        for raw in [
            b"{}".as_slice(),
            b"[]",
            br#"{"schema_version":1,"schema_version":1}"#,
        ] {
            assert!(prepare(raw).is_err())
        }
    }
    #[test]
    fn source_import_mode_refuses_service_options() {
        let fields = BTreeMap::from([
            ("--db".into(), "/fixed/db".into()),
            ("--generation".into(), "g".into()),
            ("--plan-file".into(), "/fixed/plan".into()),
            ("--plan-sha256".into(), "a".repeat(64)),
            ("--expected-head".into(), "b".repeat(64)),
            ("--expected-sequence".into(), "0".into()),
        ]);
        crate::archive_maintenance::validate_selection(
            crate::archive_maintenance::IMPORT_MODE,
            &fields,
        )
        .unwrap();
        let mut extra = fields.clone();
        extra.insert("--listen".into(), "127.0.0.1:1".into());
        assert!(crate::archive_maintenance::validate_selection(
            crate::archive_maintenance::IMPORT_MODE,
            &extra
        )
        .is_err());
        assert!(crate::archive_maintenance::validate_selection("serve", &fields).is_err());
    }
}
