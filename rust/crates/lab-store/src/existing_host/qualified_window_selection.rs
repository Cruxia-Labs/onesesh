//! Non-authorizing identity selection before the future production proof bridge.
//!
//! Neither an opaque Rust value nor an explicit expected hash authenticates its
//! caller. Supplied observation intervals are metadata, not a live clock or held
//! FreshObservation. This module performs no acquisition, publication or commit.
use super::operating_window_inspection::{self, Inspection};
use lab_core::{existing_host::operating_window::Binding, LabError};

/// Explicit comparison inputs. These are not installed-custody or permission
/// evidence. The next stage must obtain those through an owned trusted path.
pub(super) struct ExpectedWindowSelection {
    pub binding: Binding,
    pub boot_id: String,
    pub geometry_sha256: String,
    pub installed_daemon_sha256: String,
    pub worker_release_sha256: String,
    pub worker_image_id: String,
}

/// An observed-at containment assertion supplied by the caller, not sampled here.
pub(super) struct SuppliedCaptureInterval {
    pub before_unix_seconds: u64,
    pub after_unix_seconds: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum SelectionStatus {
    Incomplete,
}
const REMAINING: [&str; 4] = [
    "owned_authenticated_fresh_observation",
    "qualified_private_authorization_and_dispositions",
    "joined_worker_runtime_access_and_resource_closure",
    "current_store_permission_funding_and_counter_commit",
];

/// Selected metadata only. No Clone/Deserialize, operational-proof conversion,
/// freshness renewal or public constructor is provided. Opacity is not proof.
pub(super) struct SelectedWindowBinding {
    binding: Binding,
    inspection: Inspection,
    inspection_sha256: String,
    supplied_interval: SuppliedCaptureInterval,
}
impl SelectedWindowBinding {
    pub(super) fn selected_binding(&self) -> &Binding {
        &self.binding
    }
    pub(super) fn status(&self) -> SelectionStatus {
        SelectionStatus::Incomplete
    }
    pub(super) fn remaining_closure(&self) -> &'static [&'static str] {
        &REMAINING
    }
    pub(super) fn observed_unknown_scope(&self) -> &[String] {
        &self.inspection.unknown_scope
    }
    pub(super) fn inspection_sha256(&self) -> &str {
        &self.inspection_sha256
    }
    pub(super) fn observed_at_unix_seconds(&self) -> u64 {
        self.inspection.observed_at_unix_seconds
    }
    pub(super) fn supplied_interval(&self) -> &SuppliedCaptureInterval {
        &self.supplied_interval
    }
}
fn need(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Invalid(
            "selected window identity or supplied observation interval differs".into(),
        ))
    }
}

/// Consume an inspection and compare every selected identity. "Current" means
/// current at the retained observed-at value, never current when this is called.
/// Safe-inspection unknowns/false authority flags remain unchanged.
pub(super) fn select_window_binding(
    inspection: Inspection,
    expected: ExpectedWindowSelection,
    supplied_interval: SuppliedCaptureInterval,
) -> Result<SelectedWindowBinding, LabError> {
    expected.binding.validate()?;
    need(
        supplied_interval.before_unix_seconds > 0
            && supplied_interval.before_unix_seconds <= supplied_interval.after_unix_seconds
            && supplied_interval.after_unix_seconds <= i64::MAX as u64,
    )?;
    // Inspection is an existing serde type, not an authenticated token. Reuse
    // its single strict validator rather than assuming its constructor history.
    let raw = lab_core::canonical_record_bytes(
        &serde_json::to_value(inspection).map_err(crate::storage)?,
    )?;
    let inspection = operating_window_inspection::inspect(
        &raw,
        &expected.binding.generation,
        &expected.boot_id,
    )?;
    let selected = inspection.selected_start_binding();
    selected.validate()?;
    need(
        selected == expected.binding
            && inspection.window_status == "current"
            && inspection.binding.boot_id == expected.boot_id
            && inspection.binding.geometry_sha256 == expected.geometry_sha256
            && inspection.binding.installed_daemon_sha256 == expected.installed_daemon_sha256
            && inspection.binding.worker_release_sha256 == expected.worker_release_sha256
            && inspection.binding.worker_image_id == expected.worker_image_id
            && supplied_interval.before_unix_seconds <= inspection.observed_at_unix_seconds
            && inspection.observed_at_unix_seconds <= supplied_interval.after_unix_seconds,
    )?;
    Ok(SelectedWindowBinding {
        binding: selected,
        inspection,
        inspection_sha256: sagrada_lab::sha256(&raw),
        supplied_interval,
    })
}

#[cfg(test)]
#[path = "qualified_window_selection_tests.rs"]
mod tests;
