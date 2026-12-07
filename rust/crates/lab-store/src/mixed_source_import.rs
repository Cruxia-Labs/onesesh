//! Offline bounded source preparation; no canonical commands or authority.
use crate::{Store, StoreInfo};
use lab_core::LabError;
use std::collections::BTreeMap;
fn bad() -> LabError {
    LabError::Invalid("mixed source import refused".into())
}
/// Fully preverified immutable source bytes. This is not activation evidence.
#[derive(Clone)]
pub struct PreparedMixedSourceBank {
    sender: Vec<u8>,
    selection: Vec<u8>,
    objects: BTreeMap<String, Vec<u8>>,
    uid: u32,
}
impl PreparedMixedSourceBank {
    pub fn verify(
        sender: Vec<u8>,
        selection: Vec<u8>,
        objects: BTreeMap<String, Vec<u8>>,
        uid: u32,
    ) -> Result<Self, LabError> {
        if sender.len() > 131072
            || selection.len() > 16384
            || objects.len() > 64
            || objects
                .values()
                .try_fold(0usize, |n, b| n.checked_add(b.len()))
                .filter(|n| *n <= 4 * 1024 * 1024)
                .is_none()
        {
            return Err(bad());
        }
        crate::activation::verify_memory_sources(&objects, &sender, &selection, uid)?;
        Ok(Self {
            sender,
            selection,
            objects,
            uid,
        })
    }
}
impl Store {
    pub fn import_mixed_source_bank_v1(
        &mut self,
        expected: &StoreInfo,
        bank: PreparedMixedSourceBank,
    ) -> Result<serde_json::Value, LabError> {
        let before = self.info()?;
        let pause = self.entity("lab:control")?.ok_or_else(bad)?;
        if &before != expected
            || pause.kind != "lab"
            || pause.version == 0
            || pause.data != serde_json::json!({"paused":true})
            || bank.uid != unsafe { libc::geteuid() }
        {
            return Err(bad());
        }
        // The Store owns the sole writer; each put uses existing allowance accounting.
        // Partial publication/uncertain sync is preserved, never removed or refunded.
        let mut published = 0usize;
        for bytes in bank
            .objects
            .values()
            .chain(std::iter::once(&bank.selection))
        {
            self.private_archives.put(bytes).map_err(|_|LabError::Storage(format!("mixed source import incomplete after {published} verified objects; reconcile retained allowance and objects")))?;
            published += 1;
        }
        crate::activation::verify_memory_sources(
            &bank.objects,
            &bank.sender,
            &bank.selection,
            bank.uid,
        )?;
        for (digest, bytes) in &bank.objects {
            if self.private_archives.read(digest).map_err(crate::storage)? != *bytes {
                return Err(bad());
            }
        }
        let selection_sha = sagrada_lab::sha256(&bank.selection);
        if self
            .private_archives
            .read(&selection_sha)
            .map_err(crate::storage)?
            != bank.selection
            || self.info() != Ok(before.clone())
            || self.entity("lab:control")? != Some(pause)
        {
            return Err(bad());
        }
        Ok(
            serde_json::json!({"schema_version":1,"profile":"mixed_source_bank_import_v1","store":before,"selection_sha256":selection_sha,"verified_objects":published,"canonical_transition":false,"execution_authority":false,"financial_authority":false,"service_started":false,"automatic_retry":false}),
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use lab_artifacts::{ArchiveStore, PartitionedPublicationPlanV2, PublicationLimits};
    fn pause(store: &mut Store, value: bool) {
        store
            .execute(&lab_core::Envelope {
                schema_version: 2,
                command_id: format!("pause-{value}"),
                expected_head: None,
                preconditions: BTreeMap::from([(
                    "lab:control".into(),
                    store
                        .entity("lab:control")
                        .unwrap()
                        .map_or(0, |e| e.version),
                )]),
                command_type: "lab.pause".into(),
                payload: serde_json::json!({"paused":value}),
            })
            .unwrap();
    }
    fn plan(files: u64) -> PartitionedPublicationPlanV2 {
        let l = |bytes, files| PublicationLimits {
            maximum_payload_bytes: bytes,
            maximum_files: files,
        };
        PartitionedPublicationPlanV2 {
            allocation_identity_sha256: "a".repeat(64),
            baseline_ceiling: l(1024, 64),
            preparation_growth: l(4 * 1024 * 1024, files),
            old_collection_growth: l(1024, 4),
            new_lifecycle_growth: l(1024, 4),
        }
    }
    #[test]
    fn malformed_source_bank_never_becomes_prepared() {
        assert!(PreparedMixedSourceBank::verify(vec![], vec![], BTreeMap::new(), 11001).is_err());
    }
    #[test]
    #[ignore = "requires exact admitted mixed corpus and unprivileged daemon UID11001"]
    fn actual_mixed_import_preserves_authority_and_allowance_on_faults() {
        assert_eq!(unsafe { libc::geteuid() }, 11001);
        let temp = tempfile::tempdir().unwrap();
        let input = ArchiveStore::create(&temp.path().join("input")).unwrap();
        let episode =
            std::path::PathBuf::from(std::env::var("ONESESH_MIXED_ARCHIVE_EPISODE").unwrap());
        let sources =
            std::path::PathBuf::from(std::env::var("ONESESH_MIXED_ARCHIVE_SOURCES").unwrap());
        let (sender, selection) = crate::activation::retained_mixed_fixture_corpus(
            &input,
            &episode,
            &sources,
            std::path::Path::new("/var/lib/onesesh-tiny-host-v1"),
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&selection).unwrap();
        let mut objects = BTreeMap::new();
        for r in parsed["objects"].as_object().unwrap().values() {
            let h = r["sha256"].as_str().unwrap();
            objects.insert(h.to_owned(), input.read(h).unwrap());
        }
        let bank = PreparedMixedSourceBank::verify(
            sender.clone(),
            selection.clone(),
            objects.clone(),
            11001,
        )
        .unwrap();
        let path = temp.path().join("store");
        let mut store = Store::create(&path, "import-tests").unwrap();
        assert!(Store::open(&path, "import-tests").is_err());
        let before = store.info().unwrap();
        assert!(store
            .import_mixed_source_bank_v1(&before, bank.clone())
            .is_err());
        pause(&mut store, true);
        let expected = store.info().unwrap();
        store
            .install_archive_guard_v2(&expected, &plan(128))
            .unwrap();
        let mut stale = expected.clone();
        stale.sequence += 1;
        assert!(store
            .import_mixed_source_bank_v1(&stale, bank.clone())
            .is_err());
        let mut changed = objects.clone();
        changed.values_mut().next().unwrap().push(0);
        assert!(PreparedMixedSourceBank::verify(sender, selection, changed, 11001).is_err());
        assert_eq!(
            store
                .private_archives
                .partitioned_publication_status()
                .unwrap()
                .publication_attempts,
            0
        );
        store
            .import_mixed_source_bank_v1(&expected, bank.clone())
            .unwrap();
        let used = store
            .private_archives
            .partitioned_publication_status()
            .unwrap();
        assert!(used.publication_attempts > 0);
        store
            .import_mixed_source_bank_v1(&expected, bank.clone())
            .unwrap();
        assert_eq!(
            store
                .private_archives
                .partitioned_publication_status()
                .unwrap(),
            used
        );
        assert_eq!(store.info().unwrap(), expected);
        store.verify().unwrap();
        let mut limited = Store::create(&temp.path().join("limited"), "limited").unwrap();
        pause(&mut limited, true);
        let tip = limited.info().unwrap();
        limited.install_archive_guard_v2(&tip, &plan(2)).unwrap();
        assert!(limited
            .import_mixed_source_bank_v1(&tip, bank.clone())
            .is_err());
        let partial = limited
            .private_archives
            .partitioned_publication_status()
            .unwrap();
        assert!(partial.publication_attempts > 0);
        assert!(limited
            .private_archives
            .read(bank.objects.keys().next().unwrap())
            .is_ok());
        assert!(limited.import_mixed_source_bank_v1(&tip, bank).is_err());
        assert_eq!(
            limited
                .private_archives
                .partitioned_publication_status()
                .unwrap(),
            partial
        );
        assert_eq!(limited.info().unwrap(), tip);
        limited.verify().unwrap();
    }
}
