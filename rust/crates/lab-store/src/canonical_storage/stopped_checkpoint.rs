//! Read an independently enrolled, paused handoff under the existing writer
//! lock. All SQLite access uses the immutable, read-only sealed-replay path.
use super::*;
use crate::{lock_path, resolved_parent, sealed_restore, storage, writer_lock_error};
use fs2::FileExt;
use std::fs::OpenOptions;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageCut {
    pub schema: String,
    /// Added by the root parent after verifying the exact six-step snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_sha256: Option<String>,
    pub sequence: u64,
    pub head: String,
    pub database_sha256: String,
    pub canonical_plan_sha256: String,
    pub artifacts: RootCut,
    pub provider_private: RootCut,
    pub legacy_private: RootCut,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootCut {
    pub journal_sha256: String,
    pub publication_attempts: u64,
    /// Journal units. Each new object costs twice its bytes and two names.
    pub preparation_remaining_charge_bytes: u64,
    pub preparation_remaining_charge_names: u64,
}

fn root_cut(pin: &str, journal: &PartitionedPublicationStatusV2) -> Result<RootCut, LabError> {
    let cap = journal.plan.preparation_growth;
    let used = journal.preparation_charged;
    Ok(RootCut {
        journal_sha256: pin.into(),
        publication_attempts: journal.publication_attempts,
        preparation_remaining_charge_bytes: cap
            .maximum_payload_bytes
            .checked_sub(used.maximum_payload_bytes)
            .ok_or_else(|| invalid("preparation charge exceeds cap"))?,
        preparation_remaining_charge_names: cap
            .maximum_files
            .checked_sub(used.maximum_files)
            .ok_or_else(|| invalid("preparation charge exceeds cap"))?,
    })
}

/// A protected operator supplies the exact stopped database and journal pins.
/// This cannot create a lock, recover a WAL, install an index or publish a file.
pub(crate) fn observe(
    path: &Path,
    tip: &StoreInfo,
    database_sha256: &str,
    pins: &SealedStoragePins,
    close: &str,
    physical_roots: impl FnOnce(&CanonicalStoragePlanV1) -> Result<(), LabError>,
) -> Result<StorageCut, LabError> {
    observe_with_roots(path, tip, database_sha256, pins, close, sealed_restore::ordinary_roots, physical_roots)
}

pub(crate) fn observe_with_roots(
    path: &Path,
    tip: &StoreInfo,
    database_sha256: &str,
    pins: &SealedStoragePins,
    close: &str,
    open_roots: impl FnOnce(&Path) -> Result<sealed_restore::PhysicalRoots, LabError>,
    physical_roots: impl FnOnce(&CanonicalStoragePlanV1) -> Result<(), LabError>,
) -> Result<StorageCut, LabError> {
    let path = resolved_parent(path)?;
    let lock = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(lock_path(&path))
        .map_err(storage)?;
    let meta = lock.metadata().map_err(storage)?;
    need(
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o7777 == 0o600,
        "incorrect stopped writer lock",
    )?;
    FileExt::try_lock_shared(&lock).map_err(writer_lock_error)?;
    let (observed, sealed) = sealed_restore::verify_cut_with_roots(
        &path,
        &tip.generation,
        tip.sequence,
        &tip.head,
        database_sha256,
        Some(pins),
        Some(close),
        open_roots,
    )?;
    need(&observed == tip, "incorrect stopped storage tip")?;
    let current = sealed
        .ok_or_else(|| invalid("stopped storage journals are missing"))?
        .current;
    physical_roots(&current.plan)?;
    Ok(StorageCut {
        schema: "olmo-stopped-publication-storage/1".into(),
        snapshot_sha256: None,
        sequence: observed.sequence,
        head: observed.head,
        database_sha256: database_sha256.into(),
        canonical_plan_sha256: current.plan_sha256,
        artifacts: root_cut(&pins.artifacts_journal_sha256, &current.artifacts)?,
        provider_private: root_cut(&pins.provider_journal_sha256, &current.provider_private)?,
        legacy_private: root_cut(&pins.archive_journal_sha256, &current.legacy_private)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{artifact_path, lock_path, private_archive_path, provider_private_path};
    use lab_core::Envelope;
    use serde_json::json;
    use std::fs;

    #[test]
    fn stopped_handoff_reads_three_exact_journals_and_refuses_an_open_or_changed_cut() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("lab.db");
        let mut store = Store::create(&db, "generated").unwrap();
        let close = "generated-close";
        store
            .execute(&Envelope {
                schema_version: 2,
                command_type: "lab.pause".into(),
                command_id: close.into(),
                preconditions: [("lab:control".into(), 0)].into(),
                expected_head: None,
                payload: json!({"paused":true}),
            })
            .unwrap();
        let tip = store.info().unwrap();
        let plan = crate::canonical_storage::tests::plan(&store);
        store
            .install_canonical_storage_guards_v1(&tip, &plan)
            .unwrap();
        store.artifacts.put(b"generated").unwrap();
        store.private_artifacts.put(b"private fixture").unwrap();
        let s = store.canonical_storage_status().unwrap();
        let sha = |file| sagrada_lab::sha256(&fs::read(file).unwrap());
        let marker = ".sagrada-publication-allowance-v2";
        let pins = SealedStoragePins {
            canonical_plan_sha256: s.plan_sha256.clone(),
            artifacts_journal_sha256: sha(artifact_path(&db).join(marker)),
            provider_journal_sha256: sha(provider_private_path(&db).join(marker)),
            archive_journal_sha256: sha(private_archive_path(&db).join(marker)),
        };
        let check = |digest: &str, current: &SealedStoragePins, close: &str| {
            observe(&db, &tip, digest, current, close, |_| Ok(()))
        };
        assert!(matches!(
            check(&"0".repeat(64), &pins, close),
            Err(LabError::Conflict(_))
        ));
        drop(store);
        let db_pin = sha(db.clone());
        let names = || {
            let mut names: Vec<_> = fs::read_dir(temp.path())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let before = names();
        let cut = check(&db_pin, &pins, close).unwrap();
        for (root, before) in [
            (&cut.artifacts, s.artifacts),
            (&cut.provider_private, s.provider_private),
            (&cut.legacy_private, s.legacy_private),
        ] {
            assert_eq!(root.publication_attempts, before.publication_attempts);
            assert_eq!(
                root.preparation_remaining_charge_bytes,
                before.plan.preparation_growth.maximum_payload_bytes
                    - before.preparation_charged.maximum_payload_bytes
            );
            assert_eq!(
                root.preparation_remaining_charge_names,
                before.plan.preparation_growth.maximum_files
                    - before.preparation_charged.maximum_files
            );
        }
        assert_eq!(db_pin, sha(db.clone()));
        assert_eq!(before, names());
        assert!(check(&db_pin, &pins, "wrong-close").is_err());
        assert!(check(&"0".repeat(64), &pins, close).is_err());
        let wrong = SealedStoragePins {
            provider_journal_sha256: "0".repeat(64),
            ..pins
        };
        assert!(check(&db_pin, &wrong, close).is_err());
        fs::remove_file(lock_path(&db)).unwrap();
        assert!(check(&db_pin, &wrong, close).is_err());
        assert!(!lock_path(&db).exists());
    }
}
