//! Assertions for the full installed-child fixture. All owning inputs must be
//! obtained from the real protected acquisition path; no proof constructors.
use super::*;
use crate::execution::{ExecutionAdmission, StartAdmission, VerifiedExecutionCommand};
pub(super) fn enroll_once(
    store: &mut Store,
    command: &Envelope,
    prepared: PreparedStorageAcquisitionV3,
    installed: &InstalledCollectorConfigurationV3,
    activation: Arc<crate::activation::VerifiedCommittedPairedActivation>,
    verifier: Arc<FixedOperationalVerifier>,
) -> Result<crate::Receipt, LabError> {
    let verified = store
        .prepare_owned_staged_enrollment(command, prepared, installed, activation, verifier)?;
    let receipt = store.execute_existing_host_policy(verified)?;
    let after = store.info()?;
    match store.select_staged_existing_host_policy(command)? {
        super::super::resource_closure::StagedPolicyAdmission::Retained(r) => {
            need(r == receipt, "duplicate staged enrollment receipt differs")?
        }
        super::super::resource_closure::StagedPolicyAdmission::Pending(_) => {
            return Err(invalid("duplicate enrollment became new acquisition"))
        }
    }
    need(store.info()? == after, "duplicate enrollment changed Store")?;
    store.verify()?;
    Ok(receipt)
}
pub(super) fn consume_once(
    store: &mut Store,
    command: &Envelope,
    verified: VerifiedExecutionCommand,
) -> Result<StartAdmission, LabError> {
    let admission = store.consume_start(verified)?;
    let receipt = match &admission {
        StartAdmission::Fresh { receipt, .. } => receipt,
        StartAdmission::Retained(_) => {
            return Err(invalid("fixture first start was already retained"))
        }
    };
    let after = store.info()?;
    match store.execution_admission(command)? {
        ExecutionAdmission::Retained(r) => need(&r == receipt, "duplicate start receipt differs")?,
        ExecutionAdmission::Pending(_) => return Err(invalid("duplicate start produced new work")),
    }
    need(
        store.info()? == after,
        "duplicate start changed counter or accounting",
    )?;
    store.verify()?;
    Ok(admission)
}

/// Enter the real owned start guard, but deliberately execute no numerical work
/// and no external sender. The opaque fixture inputs are never passed to a
/// worker. This proves only the guarded callback/completion custody boundary.
pub(super) fn complete_bounded_failure(
    admission: StartAdmission,
    sender_sha256: &str,
) -> Result<crate::local::LocalCompletion, LabError> {
    let permit = match admission {
        StartAdmission::Fresh { permit, .. } => permit,
        StartAdmission::Retained(_) => return Err(invalid("retained start cannot execute again")),
    };
    permit.invoke_tiny_bound(sender_sha256, |_owned_invocation| {
        Ok(crate::local::LocalReport {
            outcome: lab_core::execution::LocalOutcome::Failed,
            outputs: Vec::new(),
            diagnostic_code: Some("generated_fixture_no_numerical_execution".into()),
        })
    })
}
