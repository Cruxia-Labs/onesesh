//! Explicit offline maintenance of the existing private archive. This has no
//! service route, runtime, provider adapter, listener or numerical capability.
use lab_artifacts::PartitionedPublicationPlanV2;
use lab_core::LabError;
use lab_store::Store;
use std::{collections::BTreeMap, path::Path};

pub const MODE: &str = "install-archive-guard-v2";
pub const IMPORT_MODE: &str = "import-mixed-source-bank-v1";
const KEYS: [&str; 6] = ["--db", "--generation", "--plan-file", "--plan-sha256",
    "--expected-head", "--expected-sequence"];
pub const EXTRA_KEYS: [&str; 4] = ["--plan-file", "--plan-sha256",
    "--expected-head", "--expected-sequence"];
fn refused() -> LabError { LabError::Invalid("archive maintenance selection refused".into()) }
fn plan_refused(stage: &'static str) -> LabError {
    LabError::Invalid(format!("archive maintenance plan refused ({stage})"))
}

/// No partial selection, inherited activation or service configuration can
/// silently enter maintenance. Called before file or Store access.
pub fn validate_selection(mode: &str, fields: &BTreeMap<String, String>) -> Result<(), LabError> {
    if !crate::tiny_adjudication::is_mode(mode) && mode != MODE && mode != IMPORT_MODE && !crate::storage_maintenance::is_mode(mode) && mode != crate::resource_planning::MODE && mode != crate::resource_planning::POLICY_MODE
        && mode != crate::resource_planning::POLICY_ALLOWANCE_MODE {
        return if EXTRA_KEYS.iter().any(|k| fields.contains_key(*k)) { Err(refused()) } else { Ok(()) };
    }
    if fields.len() != KEYS.len() || KEYS.iter().any(|k| !fields.contains_key(*k)) {
        return Err(refused());
    }
    lab_core::validate_id(&fields["--generation"]).map_err(|_| refused())?;
    lab_core::validate_digest(&fields["--plan-sha256"]).map_err(|_| refused())?;
    lab_core::validate_digest(&fields["--expected-head"]).map_err(|_| refused())?;
    let sequence = fields["--expected-sequence"].parse::<u64>().map_err(|_| refused())?;
    if sequence.to_string() != fields["--expected-sequence"]
        || !Path::new(&fields["--db"]).is_absolute()
        || !Path::new(&fields["--plan-file"]).is_absolute() { return Err(refused()); }
    Ok(())
}

fn read_plan(path: &Path, digest: &str) -> Result<PartitionedPublicationPlanV2, LabError> {
    lab_core::validate_digest(digest).map_err(|_| refused())?;
    // Reuse the no-symlink, owner/custody, bounded and change-checked reader.
    // The plan is nonsecret; root0444 and owner0400 controls are both supported.
    let raw = crate::worker_tls::private_read(path, 64 * 1024, false)
        .map_err(|_| plan_refused("custody"))?;
    if sagrada_lab::sha256(&raw) != digest { return Err(plan_refused("hash")); }
    let value = lab_core::decode_record_json(&raw).map_err(|_| plan_refused("codec"))?;
    serde_json::from_value(value).map_err(|_| plan_refused("schema"))
}

pub fn run(fields: &BTreeMap<String, String>) -> Result<serde_json::Value, LabError> {
    validate_selection(MODE, fields)?;
    if ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"].iter()
        .any(|key| std::env::var_os(key).is_some()) { return Err(refused()); }
    let plan = read_plan(Path::new(&fields["--plan-file"]), &fields["--plan-sha256"])?;
    // Existing authority only; Store::open owns the exclusive writer lock and
    // verifies replay. A live old writer therefore prevents installation.
    let mut store = Store::open(Path::new(&fields["--db"]), &fields["--generation"])?;
    let mut expected = store.info()?;
    expected.head = fields["--expected-head"].clone();
    expected.sequence = fields["--expected-sequence"].parse().map_err(|_| refused())?;
    let status = store.install_archive_guard_v2(&expected, &plan)?;
    Ok(serde_json::json!({"schema_version":1, "profile":"private_archive_maintenance_v2",
        "plan_sha256":fields["--plan-sha256"], "status":status,
        "canonical_transition":false, "service_started":false,
        "execution_authority":false, "financial_authority":false,
        "physical_quota_qualified":false, "automatic_retry":false}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn fields() -> BTreeMap<String,String> {
        BTreeMap::from([("--db".into(),"/generated/lab.db".into()),
            ("--generation".into(),"generated".into()),
            ("--plan-file".into(),"/generated/plan.json".into()),
            ("--plan-sha256".into(),"a".repeat(64)),
            ("--expected-head".into(),"b".repeat(64)),
            ("--expected-sequence".into(),"0".into())])
    }
    fn selected_plan() -> &'static [u8] {
        br#"{"allocation_identity_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","baseline_ceiling":{"maximum_files":2048,"maximum_payload_bytes":268435456},"new_lifecycle_growth":{"maximum_files":128,"maximum_payload_bytes":134217728},"old_collection_growth":{"maximum_files":256,"maximum_payload_bytes":268435456},"preparation_growth":{"maximum_files":256,"maximum_payload_bytes":402653184}}"#
    }
    fn protected_plan(raw: &[u8], mode: u32) -> (tempfile::TempDir, std::path::PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("private-plan-canary.json");
        std::fs::write(&path, raw).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        (temp, path)
    }
    fn assert_plan_stage(raw: &[u8], stage: &'static str) {
        let (_temp, path) = protected_plan(raw, 0o400);
        assert_eq!(read_plan(&path, &sagrada_lab::sha256(raw)).unwrap_err(), plan_refused(stage));
    }
    #[test]
    fn owner_0400_selected_sized_plan_decodes_without_store_access() {
        let raw = selected_plan();
        assert_eq!(raw.len(), 409);
        let (_temp, path) = protected_plan(raw, 0o400);
        let plan = read_plan(&path, &sagrada_lab::sha256(raw)).unwrap();
        assert_eq!(plan.allocation_identity_sha256, "a".repeat(64));
        assert_eq!(plan.baseline_ceiling.maximum_payload_bytes, 268435456);
        assert_eq!(plan.preparation_growth.maximum_payload_bytes, 402653184);
        assert_eq!(plan.preparation_growth.maximum_files, 256);
        assert_eq!(plan.old_collection_growth.maximum_payload_bytes, 268435456);
        assert_eq!(plan.new_lifecycle_growth.maximum_payload_bytes, 134217728);
    }
    #[test]
    fn plan_custody_and_hash_failures_have_only_static_stage_labels() {
        let raw = selected_plan();
        let (_temp, path) = protected_plan(raw, 0o666);
        assert_eq!(read_plan(&path, &sagrada_lab::sha256(raw)).unwrap_err(), plan_refused("custody"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(read_plan(&path, &"f".repeat(64)).unwrap_err(), plan_refused("hash"));
        assert_eq!(read_plan(&path, "PRIVATE_DIGEST_CANARY").unwrap_err(), refused());
    }
    #[test]
    fn plan_codec_refuses_malformed_and_duplicate_private_values() {
        assert_plan_stage(b"PRIVATE_CODEC_CANARY: invalid JSON", "codec");
        assert_plan_stage(br#"{"PRIVATE_DUPLICATE_CANARY":1,"PRIVATE_DUPLICATE_CANARY":2}"#, "codec");
    }
    #[test]
    fn plan_schema_refuses_missing_unknown_and_wrong_top_level() {
        for raw in [b"{}".as_slice(), br#"{"PRIVATE_SCHEMA_CANARY":1}"#, b"[]"] {
            assert_plan_stage(raw, "schema");
        }
    }
    #[test]
    fn explicit_complete_selection_cannot_mix_with_service_options() {
        let base=fields(); validate_selection(MODE,&base).unwrap();
        for key in KEYS { let mut f=base.clone();f.remove(key);assert!(validate_selection(MODE,&f).is_err()); }
        for key in ["--token-file","--sandbox-systemd-startup","--listen"] {
            let mut f=base.clone();f.insert(key.into(),"unused".into());assert!(validate_selection(MODE,&f).is_err());
        }
        for mode in ["init","serve"] { assert!(validate_selection(mode,&base).is_err()); }
        for v in ["-1","00","+1","18446744073709551616"] {
            let mut f=base.clone();f.insert("--expected-sequence".into(),v.into());
            assert!(validate_selection(MODE,&f).is_err());
        }
    }
    #[test]
    fn changed_or_untyped_plan_is_rejected_before_store_access() {
        let t=tempfile::tempdir().unwrap();let p=t.path().join("plan");
        for raw in [b"{}".as_slice(),b"{\"x\":1,\"x\":2}",b"[]"] {
            std::fs::write(&p,raw).unwrap();
            std::fs::set_permissions(&p,std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(read_plan(&p,&sagrada_lab::sha256(raw)).is_err());
            assert!(read_plan(&p,&"a".repeat(64)).is_err());
        }
    }
}
