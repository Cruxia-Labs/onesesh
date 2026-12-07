//! Offline wrappers around qualified Store storage guard installation APIs.
//! No service starts, operational grants or policy changes are performed here.
use lab_core::LabError;
use std::{collections::BTreeMap, path::Path};
pub const DATABASE_MODE: &str = "install-database-guard-v1";
pub const CANONICAL_MODE: &str = "install-canonical-guards-v1";
pub const PROVIDER_CLOSE_MODE: &str = "close-provider-storage-v1";
pub const TINY_CLOSE_PREVIEW: &str = "preview-tiny-completed-storage-v1";
pub const TINY_CLOSE: &str = "close-tiny-completed-storage-v1";
pub const PROVIDER_EXPANSION_MODE: &str = "prepare-provider-storage-expansion-v1";
pub const PUBLIC_EXPANSION_MODE: &str = "prepare-public-file-expansion-v1";
pub const ARCHIVE_EXPANSION_MODE: &str = "prepare-archive-name-expansion-v1";
pub const ARCHIVE_BOOTSTRAP_MODE: &str = "bootstrap-archive-name-expansion-v1";
pub fn is_mode(mode: &str) -> bool {
    matches!(mode, DATABASE_MODE | CANONICAL_MODE | PROVIDER_CLOSE_MODE | TINY_CLOSE_PREVIEW | TINY_CLOSE | PROVIDER_EXPANSION_MODE
             | PUBLIC_EXPANSION_MODE | ARCHIVE_EXPANSION_MODE | ARCHIVE_BOOTSTRAP_MODE)
}
fn refused() -> LabError {
    LabError::Invalid("storage maintenance selection refused".into())
}
pub fn run(mode: &str, fields: &BTreeMap<String, String>) -> Result<serde_json::Value, LabError> {
    if !is_mode(mode) {
        return Err(refused());
    }
    crate::archive_maintenance::validate_selection(mode, fields)?;
    if ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"]
        .iter()
        .any(|k| std::env::var_os(k).is_some())
    {
        return Err(refused());
    }
    let raw = crate::worker_tls::private_read(Path::new(&fields["--plan-file"]), 65536, false)
        .map_err(|_| refused())?;
    if sagrada_lab::sha256(&raw) != fields["--plan-sha256"] {
        return Err(refused());
    }
    let value = lab_core::decode_record_json(&raw)?;
    if mode == ARCHIVE_BOOTSTRAP_MODE {
        let ticket: lab_store::canonical_storage::ArchiveBootstrap =
            serde_json::from_value(value).map_err(|_| refused())?;
        if ticket.store.generation != fields["--generation"]
            || ticket.store.head != fields["--expected-head"]
            || ticket.store.sequence.to_string() != fields["--expected-sequence"] {
            return Err(refused());
        }
        let object=lab_store::Store::bootstrap_archive_name_expansion(Path::new(&fields["--db"]),&ticket)?;
        return Ok(serde_json::json!({"profile":"retained_archive_name_expansion_plan_v1","store":ticket.store,
            "artifact":{"sha256":object.sha256,"bytes":object.bytes},"canonical_transition":false,
            "service_started":false,"execution_authority":false}));
    }
    // Decode/validate the selected finite plan before taking the writer lock.
    enum Plan {
        Database(lab_store::database_capacity::Profile),
        Canonical(lab_store::canonical_storage::CanonicalStoragePlanV1),
        ProviderClose(lab_core::Envelope),
        TinyPreview { command_id:String, execution_id:String },
        TinyClose(lab_core::Envelope),
        FileExpansion { new_file_ceiling: u64, retain_plan: bool },
        ArchiveExpansion { new_file_ceiling: u64 },
    }
    let selected = if mode == DATABASE_MODE {
        let p: lab_store::database_capacity::Profile =
            serde_json::from_value(value).map_err(|_| refused())?;
        p.limits()?;
        if p.authority_generation != fields["--generation"]
            || p.expected_head != fields["--expected-head"]
        {
            return Err(refused());
        }
        Plan::Database(p)
    } else if mode == TINY_CLOSE_PREVIEW {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Selection { command_id:String, execution_id:String }
        let preview:Selection=serde_json::from_value(value).map_err(|_|refused())?;
        lab_core::validate_id(&preview.command_id)?;
        lab_core::validate_id(&preview.execution_id)?;
        Plan::TinyPreview{command_id:preview.command_id,execution_id:preview.execution_id}
    } else if mode == PROVIDER_CLOSE_MODE || mode == TINY_CLOSE {
        let command: lab_core::Envelope = serde_json::from_value(value).map_err(|_| refused())?;
        lab_core::validate_envelope(&command)?;
        if command.expected_head.as_deref() != Some(fields["--expected-head"].as_str()) {
            return Err(refused());
        }
        match (mode,command.command_type.as_str()) {
            (PROVIDER_CLOSE_MODE,lab_core::provider_storage::CLOSE_COMMAND) => Plan::ProviderClose(command),
            (TINY_CLOSE,lab_core::operating_policy::result_storage::closure::COMMAND) => Plan::TinyClose(command),
            _ => return Err(refused()),
        }
    } else if mode == ARCHIVE_EXPANSION_MODE {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Expansion { schema_version:u32, new_file_ceiling:u64 }
        let e:Expansion=serde_json::from_value(value).map_err(|_|refused())?;
        if e.schema_version!=1 || e.new_file_ceiling==0 { return Err(refused()); }
        Plan::ArchiveExpansion{new_file_ceiling:e.new_file_ceiling}
    } else if mode == PROVIDER_EXPANSION_MODE || mode == PUBLIC_EXPANSION_MODE {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Expansion {
            schema_version: u32,
            new_file_ceiling: u64,
            #[serde(default)]
            retain_plan: bool,
        }
        let expansion: Expansion = serde_json::from_value(value).map_err(|_| refused())?;
        if expansion.schema_version != 1 || expansion.new_file_ceiling == 0 {
            return Err(refused());
        }
        Plan::FileExpansion { new_file_ceiling: expansion.new_file_ceiling, retain_plan: expansion.retain_plan }
    } else {
        let p: lab_store::canonical_storage::CanonicalStoragePlanV1 =
            serde_json::from_value(value).map_err(|_| refused())?;
        p.validate()?;
        if p.generation != fields["--generation"] {
            return Err(refused());
        }
        Plan::Canonical(p)
    };
    let mut store = lab_store::Store::open(Path::new(&fields["--db"]), &fields["--generation"])?;
    if let Plan::TinyClose(command) = &selected {
        if store.receipt(&command.command_id)?.is_some() {
            // The store compares the exact request hash before it consults
            // a later head or any capacity consumed after this receipt.
            return serde_json::to_value(store.commit_tiny_storage_close(command)?).map_err(|_|refused());
        }
    }
    let before = store.info()?;
    if before.head != fields["--expected-head"]
        || before.sequence.to_string() != fields["--expected-sequence"]
    {
        return Err(refused());
    }
    let status = match selected {
        Plan::Database(p) => serde_json::to_value(store.install_database_capacity(&p)?),
        Plan::Canonical(p) => {
            serde_json::to_value(store.install_canonical_storage_guards_v1(&before, &p)?)
        }
        Plan::ProviderClose(command) => {
            return serde_json::to_value(store.commit_provider_storage_close(&command)?)
                .map_err(|_| refused());
        }
        Plan::TinyPreview{command_id,execution_id} => {
            return serde_json::to_value(store.preview_tiny_storage_close(&command_id,&execution_id)?).map_err(|_|refused());
        }
        Plan::TinyClose(command) => {
            return serde_json::to_value(store.commit_tiny_storage_close(&command)?).map_err(|_|refused());
        }
        Plan::ArchiveExpansion { new_file_ceiling } => {
            use base64::{engine::general_purpose::STANDARD, Engine};
            let prepared=store.prepare_archive_name_expansion(&before,new_file_ceiling)?;
            return Ok(serde_json::json!({"schema_version":1,"profile":"prepared_archive_name_expansion_v1",
                "bootstrap":prepared.bootstrap,"new_plan_bytes_base64":STANDARD.encode(prepared.new_plan_bytes),
                "artifacts":journal(prepared.artifacts),"provider_private":journal(prepared.provider_private),
                "legacy_private":journal(prepared.legacy_private),"canonical_transition":false,"plan_retained":false,
                "execution_authority":false}));
        }
        Plan::FileExpansion { new_file_ceiling, retain_plan } => {
            use base64::{engine::general_purpose::STANDARD, Engine};
            let (profile, expansion) = match (mode, retain_plan) {
                (PUBLIC_EXPANSION_MODE, true) => ("prepared_public_file_expansion_v1", store.retain_public_file_expansion_plan(&before, new_file_ceiling)?),
                (PUBLIC_EXPANSION_MODE, false) => ("prepared_public_file_expansion_v1", store.prepare_public_file_expansion(&before, new_file_ceiling)?),
                (PROVIDER_EXPANSION_MODE, true) => ("prepared_provider_storage_expansion_v1", store.retain_provider_file_expansion_plan(&before, new_file_ceiling)?),
                (PROVIDER_EXPANSION_MODE, false) => ("prepared_provider_storage_expansion_v1", store.prepare_provider_file_expansion(&before, new_file_ceiling)?),
                _ => return Err(refused()),
            };
            return Ok(serde_json::json!({
                "schema_version": 1,
                "profile": profile,
                "store": expansion.ledger,
                "old_plan_sha256": expansion.old_plan_sha256,
                "new_plan_sha256": expansion.new_plan_sha256,
                "new_plan_bytes_base64": STANDARD.encode(expansion.new_plan_bytes),
                "artifacts": journal(expansion.artifacts),
                "provider_private": journal(expansion.provider_private),
                "plan_retained": retain_plan,
                "canonical_transition": false,
                "execution_authority": false,
            }));
        }
    }
    .map_err(|_| refused())?;
    if store.info()? != before {
        return Err(LabError::Conflict(
            "storage maintenance changed Store tip; reconcile retained guards".into(),
        ));
    }
    Ok(
        serde_json::json!({"schema_version":1,"profile":"offline_storage_guard_installation_v1","mode":mode,"plan_sha256":fields["--plan-sha256"],"store":before,"status":status,"canonical_transition":false,"physical_capacity_reserved":false,"execution_authority":false,"financial_authority":false,"service_started":false,"automatic_retry":false}),
    )
}
fn journal(candidate: lab_artifacts::PreparedPublicationEpochV2) -> serde_json::Value {
    use base64::{engine::general_purpose::STANDARD, Engine};
    serde_json::json!({"predecessor_sha256":candidate.predecessor_sha256,
        "predecessor_identity_sha256":candidate.predecessor_stable_identity_sha256,
        "successor_identity_sha256":candidate.successor_stable_identity_sha256,
        "successor_sha256":sagrada_lab::sha256(&candidate.journal_bytes),
        "successor_bytes_base64":STANDARD.encode(candidate.journal_bytes)})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn storage_modes_refuse_partial_or_service_selection() {
        for mode in [DATABASE_MODE, CANONICAL_MODE, PROVIDER_CLOSE_MODE, PROVIDER_EXPANSION_MODE, PUBLIC_EXPANSION_MODE,
                     ARCHIVE_EXPANSION_MODE, ARCHIVE_BOOTSTRAP_MODE] {
            let fields = BTreeMap::from([
                ("--db".into(), "/selected/db".into()),
                ("--generation".into(), "selected".into()),
                ("--plan-file".into(), "/selected/plan".into()),
                ("--plan-sha256".into(), "a".repeat(64)),
                ("--expected-head".into(), "b".repeat(64)),
                ("--expected-sequence".into(), "4".into()),
            ]);
            crate::archive_maintenance::validate_selection(mode, &fields).unwrap();
            for key in fields.keys() {
                let mut missing = fields.clone();
                missing.remove(key);
                assert!(crate::archive_maintenance::validate_selection(mode, &missing).is_err())
            }
            let mut service = fields.clone();
            service.insert("--token-file".into(), "/never-open".into());
            assert!(crate::archive_maintenance::validate_selection(mode, &service).is_err());
        }
    }
}
#[cfg(test)]
mod integration_tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    fn setup() -> (tempfile::TempDir, std::path::PathBuf, lab_store::StoreInfo) {
        let t = tempfile::tempdir().unwrap();
        let db = t.path().canonicalize().unwrap().join("lab.db");
        let mut s = lab_store::Store::create(&db, "storage-maintenance-tests").unwrap();
        s.execute(&lab_core::Envelope {
            schema_version: 2,
            command_id: "pause".into(),
            expected_head: None,
            preconditions: BTreeMap::from([("lab:control".into(), 0)]),
            command_type: "lab.pause".into(),
            payload: serde_json::json!({"paused":true}),
        })
        .unwrap();
        let info = s.info().unwrap();
        drop(s);
        (t, db, info)
    }
    fn fields(
        db: &Path,
        info: &lab_store::StoreInfo,
        value: serde_json::Value,
    ) -> BTreeMap<String, String> {
        let p = db.with_extension("plan.json");
        let raw = lab_core::canonical_record_bytes(&value).unwrap();
        std::fs::write(&p, &raw).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        BTreeMap::from([
            ("--db".into(), db.display().to_string()),
            ("--generation".into(), info.generation.clone()),
            ("--expected-head".into(), info.head.clone()),
            ("--expected-sequence".into(), info.sequence.to_string()),
            ("--plan-file".into(), p.display().to_string()),
            ("--plan-sha256".into(), sagrada_lab::sha256(&raw)),
        ])
    }
    #[test]
    fn database_cli_wrapper_preserves_tip_and_refuses_stale_writer_and_repeat() {
        let (_t, db, info) = setup();
        let p = serde_json::json!({"schema_version":1,"profile":lab_store::database_capacity::PROFILE,"authority_generation":info.generation,"expected_head":info.head,"page_size":4096,"ordinary_max_pages":1024,"hard_max_pages":2048});
        let f = fields(&db, &info, p);
        let mut stale = f.clone();
        stale.insert("--expected-sequence".into(), "99".into());
        assert!(run(DATABASE_MODE, &stale).is_err());
        assert!(
            !std::path::PathBuf::from(format!("{}.database-capacity-v1", db.display())).exists()
        );
        let owner = lab_store::Store::open(&db, &info.generation).unwrap();
        assert!(run(DATABASE_MODE, &f).is_err());
        drop(owner);
        let out = run(DATABASE_MODE, &f).unwrap();
        assert_eq!(out["store"], serde_json::to_value(&info).unwrap());
        assert_eq!(out["physical_capacity_reserved"], false);
        assert!(run(DATABASE_MODE, &f).is_err());
        let reopened = lab_store::Store::open(&db, &info.generation).unwrap();
        assert_eq!(reopened.info().unwrap(), info);
        assert!(reopened.database_capacity_status().unwrap().is_some());
        reopened.verify().unwrap();
    }
    #[test]
    fn canonical_cli_wrapper_preserves_existing_legacy_plan_and_reconciles_same_plan() {
        let (_t, db, info) = setup();
        let limits = |b, f| lab_artifacts::PublicationLimits {
            maximum_payload_bytes: b,
            maximum_files: f,
        };
        let old = lab_artifacts::PartitionedPublicationPlanV2 {
            allocation_identity_sha256: "a".repeat(64),
            baseline_ceiling: limits(1048576, 64),
            preparation_growth: limits(4194304, 64),
            old_collection_growth: limits(1048576, 16),
            new_lifecycle_growth: limits(1048576, 16),
        };
        let mut store = lab_store::Store::open(&db, &info.generation).unwrap();
        store.install_archive_guard_v2(&info, &old).unwrap();
        drop(store);
        let root = |suffix: &str| {
            let m = std::fs::metadata(format!("{}{suffix}", db.display())).unwrap();
            lab_artifacts::RootIdentity {
                device: m.dev(),
                inode: m.ino(),
            }
        };
        let alloc = |suffix| lab_store::canonical_storage::RootAllocation {
            identity: root(suffix),
            baseline_ceiling: limits(1048576, 64),
            preparation_growth: limits(4194304, 64),
            old_collection_growth: limits(1048576, 16),
            new_lifecycle_growth: limits(1048576, 16),
        };
        let p = lab_store::canonical_storage::CanonicalStoragePlanV1 {
            schema_version: 1,
            profile: lab_store::canonical_storage::PROFILE.into(),
            generation: info.generation.clone(),
            existing_host_policy_sha256: "b".repeat(64),
            artifacts: alloc(".artifacts"),
            provider_private: alloc(".provider-private"),
            legacy_private: lab_store::canonical_storage::LegacyRootAllocation {
                identity: root(".legacy-private"),
                plan: old.clone(),
            },
            maximum_tiny_allocations: 1,
            tiny_per_execution: lab_store::canonical_storage::RootPublicationLimits {
                artifacts: limits(1024, 2),
                provider_private: limits(0, 0),
                legacy_private: limits(0, 0),
            },
        };
        let f = fields(&db, &info, serde_json::to_value(&p).unwrap());
        let first = run(CANONICAL_MODE, &f).unwrap();
        let second = run(CANONICAL_MODE, &f).unwrap();
        assert_eq!(first, second);
        let s = lab_store::Store::open(&db, &info.generation).unwrap();
        assert_eq!(s.info().unwrap(), info);
        let status = s.canonical_storage_status().unwrap();
        assert_eq!(status.plan.legacy_private.plan, old);
        s.verify().unwrap();
        drop(s);
        // Reuse this genuine three-root CLI fixture to qualify the successor's
        // prepare and intermediate bootstrap modes, including exact arguments.
        use base64::{engine::general_purpose::STANDARD, Engine};
        std::fs::remove_file(db.with_extension("plan.json")).unwrap();
        let prep=fields(&db,&info,serde_json::json!({"schema_version":1,"new_file_ceiling":128}));
        let out=run(ARCHIVE_EXPANSION_MODE,&prep).unwrap();
        assert_eq!(out["bootstrap"]["previous_plan_sha256"],status.plan_sha256);
        let select=|role:&str,suffix:&str|{
            let path=std::path::PathBuf::from(format!("{}{suffix}",db.display())).join(".sagrada-publication-allowance-v2");
            let prev=std::fs::read(&path).unwrap();
            assert_eq!(sagrada_lab::sha256(&prev),out[role]["predecessor_sha256"].as_str().unwrap());
            let raw=STANDARD.decode(out[role]["successor_bytes_base64"].as_str().unwrap()).unwrap();
            assert_eq!(sagrada_lab::sha256(&raw),out[role]["successor_sha256"].as_str().unwrap());
            std::fs::write(path,raw).unwrap();
        };
        std::fs::remove_file(db.with_extension("plan.json")).unwrap();
        let boot=fields(&db,&info,out["bootstrap"].clone());
        assert!(run(ARCHIVE_BOOTSTRAP_MODE,&boot).is_err());
        select("legacy_private",".legacy-private");
        let retained=run(ARCHIVE_BOOTSTRAP_MODE,&boot).unwrap();
        assert_eq!(retained["artifact"]["sha256"],out["bootstrap"]["successor_plan_sha256"]);
        assert_eq!(run(ARCHIVE_BOOTSTRAP_MODE,&boot).unwrap(),retained);
        select("provider_private",".provider-private");
        select("artifacts",".artifacts");
        let s=lab_store::Store::open(&db,&info.generation).unwrap();
        s.verify().unwrap();
        assert_eq!(s.canonical_storage_status().unwrap().plan_sha256,retained["artifact"]["sha256"]);
        assert_eq!(s.info().unwrap(),info);
    }
}
