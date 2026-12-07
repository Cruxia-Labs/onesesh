//! Read-only proof that a stopped, revoked clone adopted a preparation-name
//! expansion while retaining its original GPU handoff and every later charge.
use super::*;
use canonical_storage::{
    stopped_checkpoint::{RootCut, StorageCut},
    ArchiveBootstrap, SealedStoragePins,
};
use lab_artifacts::{PartitionedPublicationStatusV2, PublicationCut};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparationNameRecovery {
    #[serde(default)]
    pub followup: Option<ArchiveBootstrap>,
    pub schema_version: u32,
    pub bootstrap: ArchiveBootstrap,
    pub artifacts: RootCut,
    pub provider_private: RootCut,
    pub legacy_private: RootCut,
}

pub(super) struct GpuStorageCheckpoint {
    pub pins: SealedStoragePins,
    pub name_recovery: Option<PreparationNameRecovery>,
}

#[cfg(test)]
impl From<SealedStoragePins> for GpuStorageCheckpoint {
    fn from(pins: SealedStoragePins) -> Self {
        Self {
            pins,
            name_recovery: None,
        }
    }
}

pub(super) fn check_cut(
    expected: &RootCut,
    status: PartitionedPublicationStatusV2,
    pin: &str,
) -> Result<(), LabError> {
    let cap = status.plan.preparation_growth;
    let charged = status.preparation_charged;
    require(
        expected.journal_sha256 == pin
            && expected.publication_attempts == status.publication_attempts
            && cap
                .maximum_payload_bytes
                .checked_sub(charged.maximum_payload_bytes)
                == Some(expected.preparation_remaining_charge_bytes)
            && cap.maximum_files.checked_sub(charged.maximum_files)
                == Some(expected.preparation_remaining_charge_names),
        "GPU journal handoff or remaining preparation capacity differs",
    )
}

fn cut(root: &RootCut) -> PublicationCut<'_> {
    PublicationCut {
        digest: &root.journal_sha256,
        attempts: root.publication_attempts,
    }
}

impl PreparationNameRecovery {
    pub(super) fn check_revoke(
        &self,
        gpu: &GpuActivationEnrollment,
        db: &Connection,
        tip: &StoreInfo,
    ) -> Result<(), LabError> {
        let (_, policy) = gpu.documents()?;
        let command = format!("olmo-activation-{}-revoke", &policy.activation_sha256[..24]);
        let receipt =
            read_receipt(db, &command)?.ok_or_else(|| storage("missing selected revocation"))?;
        let stopped = &self.bootstrap.store;
        require(
            self.schema_version == 1
                && self.bootstrap.schema_version == 1
                && gpu.workspace_lineage.is_some()
                && gpu.handoff.sequence == 1426
                && self.legacy_private.preparation_remaining_charge_names == 0
                && stopped.sequence == gpu.handoff.sequence + 1
                && stopped.sequence <= tip.sequence
                && stopped.head == "99f1a653690d54a3f1045af18b2eb2c2a8f7862072978b0ad931245d40686cc2"
                && stopped.head == receipt.head
                && stopped.sequence == receipt.sequence
                && stopped.generation == tip.generation
                && stopped.schema_version == tip.schema_version
                && receipt.outcome["active"] == false
                && receipt.outcome["obligations_preserved"] == true
                && receipt.outcome["activation_id"] == gpu.predecessor_activation_sha256
                && receipt.outcome["dispatch_authorized"] == false,
            "archive expansion does not bind the selected revoke",
        )?;
        if tip.sequence == stopped.sequence {
            Store::verify_ohio_1427_obligations(db, stopped)?;
        }
        Ok(())
    }

    pub(super) fn check_roots(
        &self,
        handoff: &StorageCut,
        source: &SealedStoragePins,
        current: &SealedStoragePins,
        public: &ArtifactStore,
        provider: &ArtifactStore,
        archive: &ArchiveStore,
    ) -> Result<(), LabError> {
        if let Some(t)=&self.followup {
            return self.verify_1477(t,handoff,source,current,public,provider,archive)
        }
        self.check_original(handoff,source,current,public,provider,archive,None)
    }
    fn check_original(
        &self,
        handoff: &StorageCut,
        source: &SealedStoragePins,
        current: &SealedStoragePins,
        public: &ArtifactStore,
        provider: &ArtifactStore,
        archive: &ArchiveStore,
        later:Option<&SealedStoragePins>,
    ) -> Result<(), LabError> {
        let ticket = &self.bootstrap;
        require(
            self.schema_version == 1
                && ticket.schema_version == 1
                && handoff.canonical_plan_sha256 == source.canonical_plan_sha256
                && ticket.previous_plan_sha256 == source.canonical_plan_sha256
                && ticket.successor_plan_sha256 == current.canonical_plan_sha256
                && ticket.artifacts_predecessor_sha256 == self.artifacts.journal_sha256
                && ticket.provider_predecessor_sha256 == self.provider_private.journal_sha256,
            "name expansion has different plan or predecessor marker selections",
        )?;
        let original = canonical_storage::load_current_plan(
            archive,
            &ticket.previous_plan_sha256,
            &ticket.store.generation,
        )?;
        require(
            original
                .legacy_private
                .plan
                .preparation_growth
                .maximum_files
                == 1024
                && ticket.new_file_ceiling == 1184,
            "archive name expansion exceeds the enrolled 1024 to 1184 transition",
        )?;
        let (expanded, data, sha) = canonical_storage::expanded_archive_plan(
            &original,
            &ticket.previous_plan_sha256,
            ticket.new_file_ceiling,
        )?;
        // Status checks the actual three root identities against the canonical object
        // and compares each installed allocation with that object's geometry.
        require(sha==ticket.successor_plan_sha256,"Historical archive plan differs")?;
        if later.is_none() {
        let active =
            canonical_storage::status(public, provider, archive, &ticket.store.generation)?;
            require(active.plan==expanded && active.plan_sha256==sha,"Installed archive allocation differs")?;
        }
        for (root, start, stopped, origin_pin, live_pin, allocation, retained) in [
            (
                public,
                &handoff.artifacts,
                &self.artifacts,
                &source.artifacts_journal_sha256,
                &current.artifacts_journal_sha256,
                &original.artifacts, later.map(|p|(p.artifacts_journal_sha256.as_str(),521)),
            ),
            (
                provider,
                &handoff.provider_private,
                &self.provider_private,
                &source.provider_journal_sha256,
                &current.provider_journal_sha256,
                &original.provider_private, later.map(|p|(p.provider_journal_sha256.as_str(),318)),
            ),
        ] {
            let (before, at_stop) = root
                .verified_identity_epoch_at(
                    &allocation.plan(&ticket.previous_plan_sha256),
                    &allocation.plan(&sha),
                    cut(start),
                    cut(stopped),
                    live_pin, retained,
                )
                .map_err(storage)?;
            check_cut(start, before, origin_pin)?;
            check_cut(stopped, at_stop, &stopped.journal_sha256)?;
        }
        let (before, at_stop) = archive
            .verified_name_epoch_at(
                &original.legacy_private.plan,
                &expanded.legacy_private.plan,
                cut(&handoff.legacy_private),
                cut(&self.legacy_private),
                &current.archive_journal_sha256,
                &ticket.archive_predecessor_identity_sha256,
                &ticket.archive_successor_sha256,
                &sha,
                data.len() as u64, later.map(|v|v.archive_journal_sha256.as_str()),
            )
            .map_err(storage)?;
        require(
            at_stop.preparation_charged == ticket.preparation_charged,
            "archive expansion omitted an earlier preparation charge",
        )?;
        check_cut(
            &handoff.legacy_private,
            before,
            &source.archive_journal_sha256,
        )?;
        check_cut(
            &self.legacy_private,
            at_stop,
            &self.legacy_private.journal_sha256,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{fs, path::Path};

    const MARKER: &str = ".sagrada-publication-allowance-v2";

    fn inventory(store: &Store) -> (StorageCut, SealedStoragePins) {
        let status = store.canonical_storage_status().unwrap();
        let root = |path: &Path, s: PartitionedPublicationStatusV2| RootCut {
            journal_sha256: sagrada_lab::sha256(&fs::read(path.join(MARKER)).unwrap()),
            publication_attempts: s.publication_attempts,
            preparation_remaining_charge_bytes: s.plan.preparation_growth.maximum_payload_bytes
                - s.preparation_charged.maximum_payload_bytes,
            preparation_remaining_charge_names: s.plan.preparation_growth.maximum_files
                - s.preparation_charged.maximum_files,
        };
        let cut = StorageCut {
            sequence: 1426,
            head: "a".repeat(64),
            database_sha256: "b".repeat(64),
            schema: "olmo-stopped-publication-storage/1".into(),
            snapshot_sha256: None,
            canonical_plan_sha256: status.plan_sha256,
            artifacts: root(store.artifacts.root(), status.artifacts),
            provider_private: root(store.private_artifacts.root(), status.provider_private),
            legacy_private: root(store.private_archives.root(), status.legacy_private),
        };
        let pins = SealedStoragePins {
            canonical_plan_sha256: cut.canonical_plan_sha256.clone(),
            artifacts_journal_sha256: cut.artifacts.journal_sha256.clone(),
            provider_journal_sha256: cut.provider_private.journal_sha256.clone(),
            archive_journal_sha256: cut.legacy_private.journal_sha256.clone(),
        };
        (cut, pins)
    }

    #[test]
    fn gpu_activation_name_recovery_proves_old_cut_failed_work_bootstrap_and_later_charges() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("lab.db");
        let mut store = Store::create(&db, "name-recovery-fixture").unwrap();
        store
            .execute(&Envelope {
                schema_version: 2,
                command_id: "inactive".into(),
                expected_head: None,
                preconditions: [("lab:control".into(), 0)].into(),
                command_type: "lab.pause".into(),
                payload: json!({"paused":true}),
            })
            .unwrap();
        let cut = store.info().unwrap();
        let mut plan = canonical_storage::tests::plan(&store);
        plan.legacy_private.plan.preparation_growth.maximum_files = 1024;
        store
            .install_canonical_storage_guards_v1(&cut, &plan)
            .unwrap();
        let (handoff, origin) = inventory(&store);
        store
            .private_archives
            .put(b"failed-activation-prefix")
            .unwrap();
        store
            .private_artifacts
            .put(b"private-activation-prefix")
            .unwrap();
        let (stopped, _) = inventory(&store);
        let change = store.prepare_archive_name_expansion(&cut, 1184).unwrap();
        let public = store.artifacts.root().join(MARKER);
        let provider = store.private_artifacts.root().join(MARKER);
        let archive = store.private_archives.root().join(MARKER);
        drop(store);
        fs::write(&archive, &change.legacy_private.journal_bytes).unwrap();
        Store::bootstrap_archive_name_expansion(&db, &change.bootstrap).unwrap();
        fs::write(&public, &change.artifacts.journal_bytes).unwrap();
        fs::write(&provider, &change.provider_private.journal_bytes).unwrap();
        let store = Store::open(&db, &cut.generation).unwrap();
        let check = |proof: &PreparationNameRecovery, now: &SealedStoragePins| {
            proof.check_roots(
                &handoff,
                &origin,
                now,
                &store.artifacts,
                &store.private_artifacts,
                &store.private_archives,
            )
        };
        let mut proof = PreparationNameRecovery {
            followup:None,
            schema_version: 1,
            bootstrap: change.bootstrap,
            artifacts: stopped.artifacts,
            provider_private: stopped.provider_private,
            legacy_private: stopped.legacy_private,
        };
        let (_, initial) = inventory(&store);
        check(&proof, &initial).unwrap();
        // Publication after bootstrap must preserve both epochs on every root.
        store.artifacts.put(b"new public record").unwrap();
        store.private_artifacts.put(b"new provider record").unwrap();
        store.private_archives.put(b"new control record").unwrap();
        let (_, current) = inventory(&store);
        check(&proof, &current).unwrap();
        assert!(check(&proof, &initial).is_err());
        proof.legacy_private.preparation_remaining_charge_names += 2;
        assert!(check(&proof, &current).is_err());
        proof.legacy_private.preparation_remaining_charge_names -= 2;
        proof.provider_private.publication_attempts -= 1;
        assert!(check(&proof, &current).is_err());
        proof.provider_private.publication_attempts += 1;
        proof.bootstrap.new_file_ceiling += 2;
        assert!(check(&proof, &current).is_err());
        proof.bootstrap.new_file_ceiling -= 2;
        let mut stale = current.clone();
        stale.archive_journal_sha256 = proof.legacy_private.journal_sha256.clone();
        assert!(check(&proof, &stale).is_err());
        proof.bootstrap.archive_successor_sha256 = "f".repeat(64);
        assert!(check(&proof, &current).is_err());
        assert_eq!(store.info().unwrap(), cut);
    }
}

// Verify both historical edges. The original 1427 verifier receives the exact
// reconstructed predecessor bytes; the held filesystem stays at the latest cut.
impl PreparationNameRecovery {
    fn verify_1477(&self, forward:&ArchiveBootstrap, handoff:&StorageCut, source:&SealedStoragePins,
        current:&SealedStoragePins, a:&ArtifactStore,p:&ArtifactStore,l:&ArchiveStore)->Result<(),LabError>{
        use canonical_storage::ohio_1477 as c;
        c::ticket(forward)?;
        require(self.bootstrap.successor_plan_sha256==c::ORIGINAL && self.bootstrap.store.generation==forward.store.generation &&
            forward.successor_plan_sha256==current.canonical_plan_sha256,"Incorrect 1477 successor geometry")?;
        let old=canonical_storage::load_current_plan(l,c::ORIGINAL,&forward.store.generation)?;
        let(next,raw,id)=canonical_storage::expanded_archive_plan(&old,c::ORIGINAL,c::CEILING)?;
        let live=canonical_storage::status(a,p,l,&forward.store.generation)?;
        require(old.legacy_private.plan.preparation_growth.maximum_files==1184 &&
            id==current.canonical_plan_sha256 && id=="32760eeb31861f0775506e9f6cc86bd5548c0f1deaa94363daa9157c3675d40f" &&
            live.plan==next && live.plan_sha256==id, "Canonical plan differs from selected names-only increase")?;
        for (root,prior,current_pin,n,allocation) in [
            (a,c::PUBLIC,&current.artifacts_journal_sha256,521,&old.artifacts),
            (p,c::PROVIDER,&current.provider_journal_sha256,318,&old.provider_private)] {
            let end=||PublicationCut{digest:prior,attempts:n};
            root.verified_identity_epoch(&allocation.plan(c::ORIGINAL),&allocation.plan(&id),end(),end(),current_pin).map_err(storage)?;
        }
        let after=l.verified_name_epoch(&old.legacy_private.plan,&next.legacy_private.plan,
            PublicationCut{digest:c::BEFORE,attempts:585},PublicationCut{digest:c::ARCHIVE,attempts:592},
            &current.archive_journal_sha256,&forward.archive_predecessor_identity_sha256,&forward.archive_successor_sha256,
            &id,raw.len() as u64).map_err(storage)?.1;
        require(after.preparation_charged==c::charged(),"The prior original publications or charges changed")?;
        c::objects(l)?;
        let prior=SealedStoragePins{canonical_plan_sha256:c::ORIGINAL.into(),artifacts_journal_sha256:c::PUBLIC.into(),
            provider_journal_sha256:c::PROVIDER.into(),archive_journal_sha256:c::ARCHIVE.into()};
        self.check_original(handoff,source,&prior,a,p,l,Some(current))
    }
}
