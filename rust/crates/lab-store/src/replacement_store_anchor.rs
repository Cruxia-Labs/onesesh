//! Physical identities observed by the recovery opener. Archived records can
//! verify an earlier observation; live authority comes only from an open Store.
use crate::{activation::DirectoryIdentity, canonical_storage, replacement_fence_wire::Window};
use lab_artifacts::{ArchiveStore, RootIdentity};
use lab_core::LabError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeSet, path::PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoreAnchor {
    pub(crate) schema_version: u32,
    pub(crate) generation: String,
    pub(crate) machine_id: String,
    pub(crate) ebs_serial: String,
    pub(crate) filesystem_root: PathBuf,
    pub(crate) state: DirectoryIdentity,
    pub(crate) database: DirectoryIdentity,
    pub(crate) source_database: RootIdentity,
    pub(crate) owner_uid: u32,
    pub(crate) owner_gid: u32,
    pub(crate) canonical_plan_sha256: String,
    /// Fixed order: public, provider-private, and historical private archive.
    pub(crate) roots: [DirectoryIdentity; 3],
}
fn need(ok: bool) -> Result<(), LabError> {
    ok.then_some(()).ok_or_else(|| {
        LabError::Invalid("replacement Store enrollment or physical identities differ".into())
    })
}
impl StoreAnchor {
    fn geometry(&self) -> Result<(), LabError> {
        use crate::activation_targets::normalized;
        normalized(&self.state.path)?;
        normalized(&self.database.path)?;
        normalized(&self.filesystem_root)?;
        lab_core::validate_id(&self.generation)?;
        lab_core::validate_digest(&self.canonical_plan_sha256)?;
        let p = &self.database.path;
        need(
            self.schema_version == 1
                && p != &self.state.path
                && p.starts_with(&self.state.path)
                && self.source_database.device > 0
                && self.database.inode == self.source_database.inode
                && self.state.device > 0,
        )?;
        let paths = [
            crate::artifact_path(p),
            crate::provider_private_path(p),
            crate::private_archive_path(p),
        ];
        let mut inodes = BTreeSet::new();
        for d in [&self.state, &self.database].into_iter().chain(&self.roots) {
            need(d.inode > 0 && d.device == self.state.device && inodes.insert(d.inode))?;
        }
        need(self.roots.iter().zip(paths).all(|(d, path)| d.path == path))
    }

    /// The caller verifies and selects the original manager configuration. It
    /// supplies its storage member separately from the new target layout.
    pub(crate) fn verify_retained(&self, storage: &Value, window: &Window) -> Result<(), LabError> {
        self.geometry()?;
        window.validate()?;
        let observed_source: RootIdentity =
            serde_json::from_value(storage["source_database"].clone()).map_err(crate::storage)?;
        need(
            self.generation == window.generation
                && self.machine_id == window.machine_id
                && self.ebs_serial == window.ebs_serial
                && storage["cut"]["generation"] == self.generation
                && storage["machine_id"] == self.machine_id
                && storage["ebs_serial"] == self.ebs_serial
                && self.source_database == observed_source
                && storage["owner_uid"] == self.owner_uid
                && storage["owner_gid"] == self.owner_gid
                && storage["mount"].as_str() == self.state.path.to_str()
                && self.state.path.to_str().is_some()
                && storage["database"].as_str() == self.database.path.to_str()
                && self.database.path.to_str().is_some()
                && storage["filesystem_root"].as_str() == self.filesystem_root.to_str()
                && self.filesystem_root.to_str().is_some()
                && storage["journals"]["canonical_plan_sha256"] == self.canonical_plan_sha256,
        )
    }

    /// A relocated disk may have a different device number. The original plan
    /// supplies the source device and inode independently for each root.
    pub(crate) fn verify_archived_roots(&self, archives: &ArchiveStore) -> Result<(), LabError> {
        self.geometry()?;
        let plan = canonical_storage::load_current_plan(
            archives,
            &self.canonical_plan_sha256,
            &self.generation,
        )?;
        plan.validate()?;
        let original = [
            plan.artifacts.identity,
            plan.provider_private.identity,
            plan.legacy_private.identity,
        ];
        need(self.roots.iter().zip(original).all(|(observed, source)| {
            source.device == self.source_database.device && observed.inode == source.inode
        }))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn recheck_live(&self) -> Result<(), LabError> {
        self.geometry()?;
        crate::replacement_storage::recheck_store_anchor(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn gpu_activation_storage_anchor_joins_exact_original_enrollment_and_window() {
        let f: Value = serde_json::from_str(include_str!(
            "replacement_storage/cloud_fence_generated.json"
        ))
        .unwrap();
        let window: Window = serde_json::from_value(f["window"].clone()).unwrap();
        let root = |path: &str, inode| DirectoryIdentity {
            path: path.into(),
            device: 900,
            inode,
        };
        let anchor = StoreAnchor {
            schema_version: 1,
            generation: window.generation.clone(),
            machine_id: window.machine_id.clone(),
            ebs_serial: window.ebs_serial.clone(),
            filesystem_root: "/rust-authority-2881/state".into(),
            state: root("/state", 99),
            database: root("/state/lab.sqlite3", 731),
            source_database: RootIdentity {
                device: 801,
                inode: 731,
            },
            owner_uid: 11001,
            owner_gid: 11001,
            canonical_plan_sha256: "a".repeat(64),
            roots: [
                root("/state/lab.sqlite3.artifacts", 100),
                root("/state/lab.sqlite3.provider-private", 101),
                root("/state/lab.sqlite3.legacy-private", 102),
            ],
        };
        let enrollment = json!({"cut":{"generation":window.generation},"owner_uid":11001,"owner_gid":11001,
            "database":"/state/lab.sqlite3","mount":"/state","filesystem_root":"/rust-authority-2881/state",
            "machine_id":window.machine_id,"ebs_serial":window.ebs_serial,"source_database":{"device":801,"inode":731},
            "journals":{"canonical_plan_sha256":"a".repeat(64)}});
        anchor.verify_retained(&enrollment, &window).unwrap();
        for (field, wrong) in [
            ("/cut/generation", json!("other")),
            ("/owner_uid", json!(1)),
            ("/owner_gid", json!(1)),
            ("/database", json!("/state/other")),
            ("/mount", json!("/other")),
            ("/filesystem_root", json!("/other/state")),
            ("/machine_id", json!("1".repeat(32))),
            ("/ebs_serial", json!("vol9876543210abcdef0")),
            ("/source_database/inode", json!(732)),
            ("/source_database/device", json!(900)),
            ("/journals/canonical_plan_sha256", json!("f".repeat(64))),
        ] {
            let mut changed = enrollment.clone();
            assert_ne!(changed.pointer(field), Some(&wrong), "unchanged fixture at {field}");
            *changed.pointer_mut(field).unwrap() = wrong;
            assert!(
                anchor.verify_retained(&changed, &window).is_err(),
                "{field}"
            );
        }
        let mut wrong = anchor.clone();
        wrong.roots[2].device += 1;
        assert!(wrong.verify_retained(&enrollment, &window).is_err());
        let mut alias = anchor;
        alias.roots[0].inode = alias.state.inode;
        assert!(alias.verify_retained(&enrollment, &window).is_err());
    }
}
