//! Local kernel observations made by the replacement disk opener.
use super::*;
fn observed_identity(path: &Path, metadata: &fs::Metadata) -> DirectoryIdentity {
    DirectoryIdentity {
        path: path.to_owned(),
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}

impl EnrolledMount {
    pub(super) fn observe_store(
        &self,
        enrollment: &PausedDiskEnrollment,
    ) -> Result<StoreAnchor, LabError> {
        let db = &enrollment.database;
        let directory_identity = |p: &Path| -> Result<DirectoryIdentity, LabError> {
            let m = self.check(p)?;
            require(m.is_dir(), "recovery Store needs a directory")?;
            Ok(observed_identity(p, &m))
        };
        let state = directory_identity(&enrollment.mount)?;
        let held = self.directory.metadata().map_err(storage)?;
        require(
            state.inode == held.ino() && state.device == held.dev(),
            "recovery state bind was replaced",
        )?;
        let roots = [
            directory_identity(&artifact_path(db))?,
            directory_identity(&provider_private_path(db))?,
            directory_identity(&private_archive_path(db))?,
        ];
        Ok(StoreAnchor {
            schema_version: 1,
            generation: enrollment.cut.generation.clone(),
            machine_id: enrollment.machine_id.clone(),
            ebs_serial: enrollment.ebs_serial.clone(),
            filesystem_root: enrollment.filesystem_root.clone(),
            state,
            database: observed_identity(db, &self.check(db)?),
            source_database: enrollment.source_database,
            owner_uid: enrollment.owner_uid,
            owner_gid: enrollment.owner_gid,
            canonical_plan_sha256: enrollment.journals.canonical_plan_sha256.clone(),
            roots,
        })
    }

    pub(super) fn check_anchor(&self, anchor: &StoreAnchor) -> Result<(), LabError> {
        let meta = self.directory.metadata().map_err(storage)?;
        require(
            meta.is_dir() && observed_identity(&anchor.state.path, &meta) == anchor.state,
            "replacement state identity changed",
        )?;
        let db = self.check(&anchor.database.path)?;
        require(
            db.is_file()
                && db.nlink() == 1
                && db.mode() & 0o7777 == 0o600
                && db.uid() == anchor.owner_uid
                && db.gid() == anchor.owner_gid
                && observed_identity(&anchor.database.path, &db) == anchor.database,
            "replacement database no longer matches opened Store",
        )?;
        for root in &anchor.roots {
            let m = self.check(&root.path)?;
            require(
                m.is_dir()
                    && m.uid() == anchor.owner_uid
                    && m.gid() == anchor.owner_gid
                    && observed_identity(&root.path, &m) == *root,
                "replacement publication root no longer matches opened Store",
            )?;
        }
        Ok(())
    }
}

pub(crate) fn recheck_store_anchor(anchor: &StoreAnchor) -> Result<(), LabError> {
    EnrolledMount::from_source(
        &anchor.machine_id,
        &anchor.ebs_serial,
        &anchor.state.path,
        &anchor.filesystem_root,
    )?
    .check_anchor(anchor)
}

impl Store {
    pub(crate) fn observed_replacement_store(&self) -> Result<StoreAnchor, LabError> {
        let anchor = self
            .gpu_store_anchor
            .as_ref()
            .ok_or_else(|| storage("opened replacement Store required"))?;
        require(
            self.gpu_fence_origin.is_some() && self.info()?.generation == anchor.generation,
            "replacement generation differs",
        )?;
        require(
            self.database_capacity_status()?.is_some(),
            "replacement database custody guard unavailable",
        )?;
        anchor.recheck_live()?;
        self.check_open_publication_roots(anchor)?;
        Ok(anchor.clone())
    }

    pub(super) fn check_open_publication_roots(
        &self,
        anchor: &StoreAnchor,
    ) -> Result<(), LabError> {
        let held = [
            (
                self.artifacts.root(),
                self.artifacts.root_identity().map_err(storage)?,
            ),
            (
                self.private_artifacts.root(),
                self.private_artifacts.root_identity().map_err(storage)?,
            ),
            (
                self.private_archives.root(),
                self.private_archives.root_identity().map_err(storage)?,
            ),
        ];
        for ((path, id), selected) in held.into_iter().zip(&anchor.roots) {
            require(
                path == selected.path && id.device == selected.device && id.inode == selected.inode,
                "opened publication handles differ from selected disk",
            )?;
        }
        Ok(())
    }
}
