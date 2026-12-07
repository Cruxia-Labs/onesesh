//! Closed scientific admission and verification. The capability returned here
//! cannot be deserialized from a request or created with caller-supplied flags.
use crate::{read_info, request_hash, storage, SqlReader, Store};
use lab_artifacts::ArtifactStore;
use lab_core::{science as core, Envelope, LabError, StateReader};
use std::path::PathBuf;

enum Inputs {
    Genesis(String),
    Object(String),
    Revoke,
    Request {
        history: String,
        request: String,
    },
    Change {
        history: String,
        request: String,
        candidate: String,
    },
}

/// Frozen preparation inputs. Construction requires a current store read;
/// verification runs after releasing the writer mutex.
pub struct ScientificSnapshot {
    command: Envelope,
    generation: String,
    artifacts: ArtifactStore,
    inputs: Inputs,
}

/// Server-produced proof bound to one store generation, request and exact bytes.
/// No public fields, Deserialize implementation or unchecked constructor.
pub struct VerifiedScientificCommand {
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    evidence: core::Evidence,
}

pub enum ScientificAdmission {
    Retained(crate::Receipt),
    Pending(ScientificSnapshot),
}

fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn rejected() -> LabError {
    invalid("scientific artifact verification rejected")
}
fn string(command: &Envelope, field: &str) -> Result<String, LabError> {
    command
        .payload
        .get(field)
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(|| invalid("scientific command field unavailable"))
}

fn capture(command: &Envelope, reader: &impl StateReader) -> Result<Inputs, LabError> {
    lab_core::validate_envelope(command)?;
    match command.command_type.as_str() {
        "science.initialize" => Ok(Inputs::Genesis(string(command, "history_sha256")?)),
        "science.grant"
            if command.payload.get("active").and_then(|v| v.as_bool()) == Some(false) =>
        {
            Ok(Inputs::Revoke)
        }
        "science.grant" => {
            let hash = string(command, "artifact_sha256")?;
            // Reject classified provider-private content before touching public
            // custody. Revocation above remains independent of object access;
            // ordinary numerical grants are deliberately unaffected.
            lab_core::provider::require_not_private(reader, &hash)?;
            Ok(Inputs::Object(hash))
        }
        "science.admit" => {
            let investigation = string(command, "investigation_id")?;
            let (_, head) = core::current_scientific_head(reader, &investigation)?;
            let request = string(command, "request_sha256")?;
            // Pure preflight checks current grants before any admitted input is
            // read. This provisional metadata cannot be committed: only the
            // separately verified capability below enters execute_scientific.
            let evidence = core::Evidence::Request(core::RequestBinding {
                history_sha256: head.history_sha256.clone(),
                request_sha256: request.clone(),
                semantics_version: head.semantics_version,
                profile: head.profile,
            });
            core::decide(command, reader, &evidence)?;
            Ok(Inputs::Request {
                history: head.history_sha256,
                request,
            })
        }
        "science.activate" => {
            let (_, preparation) =
                core::scientific_preparation(reader, &string(command, "preparation_id")?)?;
            let candidate = string(command, "candidate_sha256")?;
            let provisional = core::Evidence::Change(core::ChangeBinding {
                input_history_sha256: preparation.history_sha256.clone(),
                input_request_sha256: preparation.request_sha256.clone(),
                candidate_sha256: candidate.clone(),
                verification_report_sha256: "0".repeat(64),
                result_history_sha256: "0".repeat(64),
                result_history_bytes: 1,
                state_hash: "0".repeat(64),
                full_state_sha256: "0".repeat(64),
                semantics_version: preparation.semantics_version,
                profile: preparation.profile,
            });
            core::decide(command, reader, &provisional)?;
            Ok(Inputs::Change {
                history: preparation.history_sha256,
                request: preparation.request_sha256,
                candidate,
            })
        }
        _ => Err(invalid("not a scientific command")),
    }
}

fn retained_or_publish(
    artifacts: &ArtifactStore,
    bytes: &[u8],
    publish: bool,
) -> Result<String, LabError> {
    let digest = sagrada_lab::sha256(bytes);
    if publish {
        let reference = artifacts.put(bytes).map_err(storage)?;
        if reference.sha256 != digest {
            return Err(storage("artifact identity mismatch"));
        }
    } else if artifacts.read(&digest).map_err(storage)? != bytes {
        return Err(storage("retained scientific evidence mismatch"));
    }
    Ok(digest)
}

fn verify_inputs(
    inputs: &Inputs,
    artifacts: &ArtifactStore,
    publish: bool,
) -> Result<core::Evidence, LabError> {
    let read = |hash: &str| artifacts.read(hash).map_err(storage);
    Ok(match inputs {
        Inputs::Revoke => core::Evidence::None,
        Inputs::Object(hash) => {
            let bytes = read(hash)?;
            core::Evidence::Object(core::ObjectBinding {
                artifact_sha256: hash.clone(),
                size_bytes: bytes.len() as u64,
            })
        }
        Inputs::Genesis(hash) => {
            let bytes = read(hash)?;
            let history = sagrada_lab::decode_history(&bytes).map_err(|_| rejected())?;
            if !history.records.is_empty() {
                return Err(invalid("scientific initialization requires empty genesis"));
            }
            let report = sagrada_lab::provenance(&bytes).map_err(|_| rejected())?;
            core::Evidence::Genesis(core::GenesisBinding {
                history_sha256: hash.clone(),
                history_bytes: bytes.len() as u64,
                state_hash: report.resulting_state_hash,
                full_state_sha256: report.full_state_sha256,
                semantics_version: sagrada_lab::SEMANTICS_VERSION.into(),
                profile: sagrada_lab::NATIVE_PROFILE.into(),
            })
        }
        Inputs::Request { history, request } => {
            let history_bytes = read(history)?;
            sagrada_lab::reconstruct(&history_bytes).map_err(|_| rejected())?;
            let request_bytes = read(request)?;
            let decoded = sagrada_lab::decode_request(&request_bytes).map_err(|_| rejected())?;
            if decoded.history_sha256 != *history || decoded.profile != sagrada_lab::NATIVE_PROFILE
            {
                return Err(rejected());
            }
            core::Evidence::Request(core::RequestBinding {
                history_sha256: history.clone(),
                request_sha256: request.clone(),
                semantics_version: sagrada_lab::SEMANTICS_VERSION.into(),
                profile: decoded.profile,
            })
        }
        Inputs::Change {
            history,
            request,
            candidate,
        } => {
            let history_bytes = read(history)?;
            let request_bytes = read(request)?;
            let candidate_bytes = read(candidate)?;
            let decoded = sagrada_lab::decode_request(&request_bytes).map_err(|_| rejected())?;
            let report = sagrada_lab::verify_change(&history_bytes, &decoded, &candidate_bytes)
                .map_err(|_| rejected())?;
            let change = sagrada_lab::decode_change(&candidate_bytes).map_err(|_| rejected())?;
            let report_bytes =
                sagrada_lab::encode_verified_change(&report).map_err(|_| rejected())?;
            let resulting_bytes =
                sagrada_lab::encode_history(&change.history).map_err(|_| rejected())?;
            let verification_report_sha256 =
                retained_or_publish(artifacts, &report_bytes, publish)?;
            let result_history_sha256 = retained_or_publish(artifacts, &resulting_bytes, publish)?;
            core::Evidence::Change(core::ChangeBinding {
                input_history_sha256: history.clone(),
                input_request_sha256: request.clone(),
                candidate_sha256: candidate.clone(),
                verification_report_sha256,
                result_history_sha256,
                result_history_bytes: resulting_bytes.len() as u64,
                state_hash: report.resulting_state_hash,
                full_state_sha256: report.full_state_sha256,
                semantics_version: sagrada_lab::SEMANTICS_VERSION.into(),
                profile: decoded.profile,
            })
        }
    })
}

impl ScientificSnapshot {
    /// May publish immutable unused artifacts; never commits coordinator state.
    pub fn verify(self) -> Result<VerifiedScientificCommand, LabError> {
        let evidence = verify_inputs(&self.inputs, &self.artifacts, true)?;
        Ok(VerifiedScientificCommand {
            command: self.command,
            generation: self.generation,
            artifact_root: self.artifacts.root().to_path_buf(),
            evidence,
        })
    }
}

impl Store {
    pub fn artifacts(&self) -> ArtifactStore {
        self.artifacts.clone()
    }

    pub fn scientific_admission(
        &self,
        command: &Envelope,
    ) -> Result<ScientificAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        if let Some(episode) = self.post_campaign_episode() { episode.check_command(command)?; }
        if !core::is_command(&command.command_type) {
            return Err(invalid("not a scientific command"));
        }
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? {
                return Err(LabError::Conflict(
                    "command ID already binds a different request".into(),
                ));
            }
            return Ok(ScientificAdmission::Retained(receipt));
        }
        let info = self.info()?;
        if command
            .expected_head
            .as_ref()
            .is_some_and(|expected| expected != &info.head)
        {
            return Err(LabError::Conflict("expected head changed".into()));
        }
        let inputs = capture(command, &SqlReader(&self.connection))?;
        Ok(ScientificAdmission::Pending(ScientificSnapshot {
            command: command.clone(),
            generation: info.generation,
            artifacts: self.artifacts.clone(),
            inputs,
        }))
    }

    pub fn execute_scientific(
        &mut self,
        verified: VerifiedScientificCommand,
    ) -> Result<crate::Receipt, LabError> {
        if read_info(&self.connection)?.generation != verified.generation
            || self.artifacts.root() != verified.artifact_root
        {
            return Err(LabError::Conflict(
                "scientific capability belongs to another store".into(),
            ));
        }
        self.execute_bound(&verified.command, Some(&verified.evidence), None, None)
    }

    pub fn scientific_head(&self, investigation: &str) -> Result<lab_core::Entity, LabError> {
        core::current_scientific_head(&SqlReader(&self.connection), investigation)
            .map(|(entity, _)| entity)
    }
}

/// Startup/audit reconstruction checks actual retained artifacts. It never
/// republishes missing objects or trusts an event's claimed verification flag.
pub(crate) fn replay(
    command: &Envelope,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
) -> Result<lab_core::Transition, LabError> {
    let inputs = capture(command, reader)?;
    let evidence = verify_inputs(&inputs, artifacts, false)?;
    core::decide(command, reader, &evidence)
}
