//! Exact owner-admitted numerical permits. Verification is outside the writer;
//! execution reservation and immutable recipient are one core transaction.
use crate::{read_info, request_hash, storage, Receipt, SqlReader, Store};
use lab_artifacts::ArtifactStore;
use lab_core::{execution, experiments as core, Envelope, LabError, StateReader};
use std::path::PathBuf;

pub enum ExperimentAdmission {
    Retained(Receipt),
    Pending(ExperimentSnapshot),
}
pub struct ExperimentSnapshot {
    command: Envelope,
    generation: String,
    artifacts: ArtifactStore,
    captured: core::Captured,
    archived: crate::execution::TinyArchiveInputs,
}
pub struct VerifiedExperimentCommand {
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    evidence: core::Evidence,
}
fn check(ok: bool, message: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Conflict(message.into()))
    }
}
fn derive(
    command: &Envelope,
    captured: core::Captured,
    artifacts: &ArtifactStore,
    archived: &crate::execution::TinyArchiveInputs,
) -> Result<core::Evidence, LabError> {
    let numerical =
        if matches!(core::request(command)?, core::Command::Revoke(_)) || captured.reused {
            None
        } else {
            let permit = captured
                .document
                .as_ref()
                .ok_or_else(|| storage("permit capture missing"))?;
            let proof =
                crate::execution::verify_tiny_objects(&core::numerical_inputs(permit), artifacts, archived)?;
            let execution::Evidence::TinyObjects { instrument, .. } = &proof else {
                return Err(storage("verified tiny proof missing"));
            };
            let request = lab_core::tiny::validate_request(
                instrument,
                &artifacts.read(&permit.request_sha256).map_err(storage)?,
            )?;
            if instrument
                .inputs
                .iter()
                .any(|input| input.role == "checkpoint")
                && permit.source_model.is_none()
            {
                return Err(LabError::Conflict(
                    "checkpoint-based experiment permit requires an accepted source model".into(),
                ));
            }
            for slot in &permit.output_policy.slots {
                check(
                    crate::investigator_tools::output_policy(slot, &request.operation)
                        && instrument
                            .outputs
                            .iter()
                            .any(|o| &o.slot == slot && o.required_on_success),
                    "permit output is not a required qualified tiny slot",
                )?;
            }
            // Scientific references are exact retained bytes, never claims that their
            // contents are true. Input artifacts are independently checked above.
            for g in std::iter::once(&permit.hypothesis)
                .chain(std::iter::once(&permit.intervention))
                .chain(permit.evidence.iter())
            {
                artifacts.read(&g.artifact_sha256).map_err(storage)?;
            }
            Some(proof)
        };
    Ok(core::Evidence {
        captured,
        numerical,
    })
}
fn archived_inputs(
    captured: &core::Captured,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    archives: &lab_artifacts::ArchiveStore,
) -> Result<crate::execution::TinyArchiveInputs, LabError> {
    match &captured.document {
        Some(permit) if !captured.reused => crate::execution::capture_tiny_archive_inputs(
            &core::numerical_inputs(permit), reader, artifacts, archives, false,
        ),
        _ => Ok(Default::default()),
    }
}
impl ExperimentSnapshot {
    pub fn verify(self) -> Result<VerifiedExperimentCommand, LabError> {
        let evidence = derive(&self.command, self.captured, &self.artifacts, &self.archived)?;
        Ok(VerifiedExperimentCommand {
            command: self.command,
            generation: self.generation,
            artifact_root: self.artifacts.root().into(),
            evidence,
        })
    }
}
impl Store {
    pub fn experiment_admission(
        &self,
        command: &Envelope,
    ) -> Result<ExperimentAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        core::validate(command)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            check(
                receipt.request_hash == request_hash(command)?,
                "command ID changed request",
            )?;
            return Ok(ExperimentAdmission::Retained(receipt));
        }
        let info = self.info()?;
        check(
            command
                .expected_head
                .as_ref()
                .is_none_or(|h| h == &info.head),
            "expected head changed",
        )?;
        let captured = core::capture(command, &SqlReader(&self.connection))?;
        Ok(ExperimentAdmission::Pending(ExperimentSnapshot {
            command: command.clone(),
            generation: info.generation,
            artifacts: self.artifacts.clone(),
            archived: archived_inputs(&captured, &SqlReader(&self.connection), &self.artifacts, &self.private_archives)?,
            captured,
        }))
    }
    pub fn execute_experiment(
        &mut self,
        verified: VerifiedExperimentCommand,
    ) -> Result<Receipt, LabError> {
        check(
            read_info(&self.connection)?.generation == verified.generation
                && self.artifacts.root() == verified.artifact_root,
            "experiment capability belongs to another store",
        )?;
        self.execute_experiment_bound(&verified.command, &verified.evidence)
    }
}
pub(crate) fn replay(
    command: &Envelope,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    archives: &lab_artifacts::ArchiveStore,
) -> Result<lab_core::Transition, LabError> {
    let captured = core::capture(command, reader)?;
    let archived = archived_inputs(&captured, reader, artifacts, archives)?;
    let evidence = derive(command, captured, artifacts, &archived)?;
    core::decide(command, reader, &evidence)
}
