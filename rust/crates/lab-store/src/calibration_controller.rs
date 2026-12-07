//! Supervised operation of the single privately selected CPU calibration.
//! No caller-supplied provider response or callback can create a dispatch permit.
use crate::activation::{FilePin, TargetEnrollment};
use crate::Receipt;
use serde::{Deserialize, Serialize};

/// Private administrator input. The HTTP operator never selects these values.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub ticket_sha256: String,
    pub target: TargetEnrollment,
    pub provider_wire: FilePin,
    pub source_window: FilePin,
    pub prior_activation_id: String,
}

#[derive(Serialize)]
pub struct SendReport {
    pub state: SendState,
    pub create_original_sha256: String,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendState {
    Created,
    Unknown,
    PriorIntent,
}

#[derive(Serialize)]
pub struct LookupReport {
    pub state: LookupState,
    pub create_original_sha256: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupState {
    Created,
    Unknown,
    NoVerifiedOriginal,
}

#[derive(Serialize)]
pub struct ReadReport {
    pub state: ObservationState,
    pub query_sha256: String,
    pub reply_sha256: String,
    pub phase_receipt: Option<Receipt>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationState {
    Unknown,
    TaskPending,
    TaskObserved,
    TaskFinished,
    Pending,
    TerminalUnsuccessful,
    StdoutObserved,
}

impl ObservationState {
    /// A task found already finished by the initial identity read lacks the
    /// original (pre-staging) task binding. Its bytes remain diagnostic evidence.
    fn commits_phase(self, has_task: bool) -> bool {
        matches!(
            (has_task, self),
            (false, Self::TaskObserved) | (true, Self::TerminalUnsuccessful | Self::StdoutObserved)
        )
    }
}

#[cfg(target_os = "linux")]
mod live;
#[cfg(target_os = "linux")]
pub use live::Lookup;
#[cfg(target_os = "linux")]
pub use live::{
    Challenge, Controller, Dispatch, Observation, Permit, Preparation, Read, Start, Verified,
};

#[cfg(test)]
mod tests {
    use super::ObservationState::*;

    #[test]
    fn only_attributable_phases_offer_a_commit() {
        for state in [Unknown, TaskPending, TaskFinished, Pending] {
            assert!(!state.commits_phase(false));
            assert!(!state.commits_phase(true));
        }
        assert!(TaskObserved.commits_phase(false));
        assert!(!TaskObserved.commits_phase(true));
        for state in [TerminalUnsuccessful, StdoutObserved] {
            assert!(!state.commits_phase(false));
            assert!(state.commits_phase(true));
        }
    }
}
