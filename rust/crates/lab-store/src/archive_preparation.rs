//! Explicit offline maintenance of the Store's existing private archive guard.
//! This mechanical operation publishes no object, command, funding, execution
//! grant or source proof. The administrator qualifies the selected plan and
//! performs it under the same Store owner; no production defaults are supplied.
use crate::{Store, StoreInfo};
use lab_artifacts::{PartitionedPublicationPlanV2, PartitionedPublicationStatusV2};
use lab_core::{Entity, LabError};
use serde::Serialize;

/// Sanitized readback only. This is not a reservation or proof that physical
/// blocks/inodes, startup headroom, scientific or financial gates qualify.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ArchivePreparationStatusV2 {
    pub store: StoreInfo,
    pub allowance: PartitionedPublicationStatusV2,
}

fn current(store: &Store) -> Result<StoreInfo, LabError> {
    store.info().map_err(|_| LabError::Storage("archive preparation Store unavailable".into()))
}
fn paused(store: &Store) -> Result<Entity, LabError> {
    let control = store.entity("lab:control")
        .map_err(|_| LabError::Storage("archive preparation control unavailable".into()))?
        .ok_or_else(|| LabError::Conflict("archive preparation requires explicit pause".into()))?;
    if control.key != "lab:control" || control.kind != "lab" || control.version == 0
        || control.data != serde_json::json!({"paused":true}) {
        return Err(LabError::Conflict("archive preparation requires explicit pause".into()));
    }
    Ok(control)
}

impl Store {
    /// Called only by explicit maintenance on the already opened, exclusively
    /// locked Store. The exact expected tip and explicit pause precede every
    /// archive operation. The private root is owned by this Store, never a
    /// caller-selected path. No SQL transition or receipt is created.
    ///
    /// A failure after installation can leave a complete or partial marker.
    /// Preserve it for reconciliation; there is no reset, migration or refund.
    /// Successful same-plan repeats retain the baseline and every charge.
    pub fn install_archive_guard_v2(
        &mut self,
        expected: &StoreInfo,
        plan: &PartitionedPublicationPlanV2,
    ) -> Result<ArchivePreparationStatusV2, LabError> {
        let before = current(self)?;
        if &before != expected {
            return Err(LabError::Conflict("archive preparation Store tip differs".into()));
        }
        let control = paused(self)?;
        let allowance = self.private_archives.install_partitioned_publication_allowance_v2(plan)
            .map_err(|_| LabError::Storage("archive guard installation/readback unavailable; reconcile before retry".into()))?;
        if current(self)? != before || paused(self)? != control {
            // Do not attempt to undo physical installation on a later error.
            return Err(LabError::Conflict("archive preparation Store changed; preserve installed guard".into()));
        }
        Ok(ArchivePreparationStatusV2 { store: before, allowance })
    }
}

#[cfg(test)]
#[path = "archive_preparation_tests.rs"]
mod tests;
