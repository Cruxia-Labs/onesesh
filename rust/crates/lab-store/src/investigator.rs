//! Exact first-request ownership for a durable investigator session.
//!
//! Verification reuses the retained context compiler and reads owned artifacts.
//! It creates neither provider transport authority nor a provider receipt.
use crate::context::RetainedContextSnapshot;
use crate::{read_info, request_hash, storage, SqlReader, Store};
use lab_artifacts::ArtifactStore;
use lab_core::{context, execution, investigator as core, Envelope, LabError, StateReader};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub enum InvestigatorAdmission {
    Retained(crate::Receipt),
    Pending(InvestigatorSnapshot),
}

pub struct InvestigatorSnapshot {
    command: Envelope,
    generation: String,
    artifacts: ArtifactStore,
    private_artifacts: ArtifactStore,
    bindings: core::CapturedBindings,
    context: RetainedContextSnapshot,
}

/// Only exact owned-input verification constructs this capability. Caller JSON
/// cannot contain or deserialize its private evidence, store, or generation.
pub struct VerifiedInvestigatorCommand {
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    evidence: core::Evidence,
}

fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}

pub(crate) fn check_extension_window(
    command: &Envelope,
    reader: &impl StateReader,
) -> Result<(), LabError> {
    let enrollment_id = match command.command_type.as_str() {
        "investigator.extend_allowance" => {
            let core::Command::ExtendAllowance(request) = core::request(command)? else {
                return Err(invalid("expected investigator allowance extension"));
            };
            request.enrollment_sha256
        }
        "investigator.recover_output_limit" => {
            use lab_core::investigator_tools as tools;
            let tools::Command::RecoverOutputLimit(request) = tools::request(command)? else {
                return Err(invalid("expected investigator output-limit recovery"));
            };
            request.enrollment_sha256
        }
        _ => return Ok(()),
    };
    let (_, enrollment) = lab_core::reserved_paid::enrollment(reader, &enrollment_id)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(storage)?.as_secs();
    let doc = enrollment.document;
    if !(doc.valid_from_unix_seconds..doc.valid_until_unix_seconds).contains(&now) {
        return Err(LabError::Conflict("investigator enrollment is outside its validity window".into()));
    }
    Ok(())
}

fn require(condition: bool, message: &str) -> Result<(), LabError> {
    if condition {
        Ok(())
    } else {
        Err(invalid(message))
    }
}

fn matches_document(bytes: &[u8], expected: &Value) -> Result<(), LabError> {
    let value = lab_core::decode_record_json(bytes)?;
    require(
        value == *expected,
        "investigator object does not match its exact retained request contract",
    )
}

fn derive(
    command: &Envelope,
    bindings: core::CapturedBindings,
    retained_context: &RetainedContextSnapshot,
    artifacts: &ArtifactStore,
    private_artifacts: &ArtifactStore,
) -> Result<core::Evidence, LabError> {
    core::validate(command)?;
    let data: context::ResearchContextData =
        serde_json::from_value(bindings.context.data.clone()).map_err(storage)?;
    let compiled = retained_context.verify(artifacts)?;
    let (request_sha256, request_bytes, manifest_sha256, manifest_bytes, owned_request) =
        if let Some(entity) = &bindings.prepared {
            let turn: lab_core::investigator_tools::PreparedTurnData =
                serde_json::from_value(entity.data.clone()).map_err(storage)?;
            let bytes = private_artifacts
                .read(&turn.request_sha256)
                .map_err(storage)?;
            let manifest = artifacts.read(&turn.manifest_sha256).map_err(storage)?;
            require(
                bytes.len() as u64 == turn.request_bytes
                    && manifest.len() as u64 == turn.manifest_bytes,
                "private prepared request size changed",
            )?;
            (
                turn.request_sha256,
                turn.request_bytes,
                turn.manifest_sha256,
                turn.manifest_bytes,
                bytes,
            )
        } else {
            (
                compiled.request_sha256.clone(),
                compiled.request_bytes.len() as u64,
                compiled.manifest_sha256.clone(),
                compiled.manifest_bytes.len() as u64,
                compiled.request_bytes.clone(),
            )
        };
    let (model, continuation_format) = core::route_identity(&data.policy.route)?;
    let specification_sha256 = match command.command_type.as_str() {
        "investigator.open" => {
            require(
                bindings.session.is_none()
                    && bindings.execution.is_none()
                    && bindings.attempt.is_none(),
                "opening an investigator cannot claim an execution",
            )?;
            None
        }
        "investigator.extend_allowance" => {
            require(
                bindings.session.is_some()
                    && bindings.execution.is_none()
                    && bindings.attempt.is_none()
                    && bindings.prepared.is_none(),
                "extending an investigator cannot bind an execution",
            )?;
            None
        }
        "investigator.bind_request" => {
            bindings
                .session
                .as_ref()
                .ok_or_else(|| invalid("investigator session snapshot missing"))?;
            let execution_entity = bindings
                .execution
                .as_ref()
                .ok_or_else(|| invalid("investigator execution snapshot missing"))?;
            let execution: execution::ExecutionData =
                serde_json::from_value(execution_entity.data.clone()).map_err(storage)?;
            let attempt_entity = bindings
                .attempt
                .as_ref()
                .ok_or_else(|| invalid("investigator attempt snapshot missing"))?;
            let attempt: execution::AttemptData =
                serde_json::from_value(attempt_entity.data.clone()).map_err(storage)?;
            require(
                execution.resource_class == execution::ResourceClass::Investigator
                    && execution.request_sha256 == request_sha256
                    && execution.scientific_owner()? == data.policy.investigation_id
                    && execution.current_attempt_id == attempt.attempt_id
                    && execution.first_attempt_id == attempt.attempt_id
                    && attempt.execution_id == execution.execution_id
                    && attempt.status == execution::AttemptStatus::Queued,
                "only the exact queued first investigator attempt can own this request",
            )?;
            require(
                data.bindings
                    .grant_bindings
                    .iter()
                    .all(|grant| execution.grant_bindings.contains(grant)),
                "execution grants omit or change retained context exposure",
            )?;
            // These documents identify a fixed route and request ownership only.
            // Their presence does not qualify transport or permit a send.
            matches_document(
                &artifacts
                    .read(&execution.specification_sha256)
                    .map_err(storage)?,
                &json!({
                    "schema_version":1,
                    "kind":"investigator_provider_v1",
                    "route":data.policy.route,
                    "model":model,
                    "continuation_format":continuation_format,
                    "request_sha256":request_sha256,
                }),
            )?;
            let instrument_bytes = artifacts
                .read(&execution.instrument_sha256)
                .map_err(storage)?;
            let instrument = lab_core::provider::decode_instrument(&instrument_bytes)?;
            let capped = data.policy.request_profile == Some(context::FreshRequestProfile::KimiFirstTurnMaxPriceV1);
            require(
                capped == instrument.as_ref().is_some_and(|i| i.profile == lab_core::provider::CAPPED_KIMI_FIRST_TURN)
                    && (!capped || bindings.prepared.is_none()),
                "capped Kimi first turn requires its exact fresh context and instrument",
            )?;
            let capped_session = data.policy.request_profile.is_some_and(|p| p.is_kimi_session());
            require(capped_session == instrument.as_ref().is_some_and(|i| i.profile == lab_core::provider::CAPPED_KIMI_SESSION),
                "capped Kimi session requires its own context and instrument")?;
            if capped_session {
                crate::provider::owned_kimi_session_terms(&owned_request, execution.reservation_nano_usd, data.policy.request_profile)?;
            }
            if capped {
                crate::provider::capped_kimi_terms(&owned_request, execution.reservation_nano_usd)?;
            }
            match instrument {
                Some(instrument) => require(
                    instrument.route == data.policy.route
                        && instrument.model == model
                        && instrument.continuation_format == continuation_format,
                    "provider bridge instrument differs from retained route",
                )?,
                None => matches_document(
                    &instrument_bytes,
                    &json!({
                        "schema_version":1,"profile":"investigator_provider_v1",
                        "route":data.policy.route,"model":model,
                        "continuation_format":continuation_format,
                    }),
                )?,
            }
            require(
                (if bindings.prepared.is_some() {
                    private_artifacts
                } else {
                    artifacts
                })
                .read(&execution.request_sha256)
                .map_err(storage)?
                    == owned_request,
                "investigator execution request bytes changed",
            )?;
            Some(execution.specification_sha256)
        }
        _ => return Err(invalid("unsupported investigator command")),
    };
    Ok(core::Evidence {
        bindings,
        request_sha256,
        request_bytes,
        manifest_sha256,
        manifest_bytes,
        specification_sha256,
    })
}

impl InvestigatorSnapshot {
    /// No writes, provider calls, credentials, private continuation, or supplied
    /// verification flags participate in this exact artifact qualification.
    pub fn verify(self) -> Result<VerifiedInvestigatorCommand, LabError> {
        let evidence = derive(
            &self.command,
            self.bindings,
            &self.context,
            &self.artifacts,
            &self.private_artifacts,
        )?;
        Ok(VerifiedInvestigatorCommand {
            command: self.command,
            generation: self.generation,
            artifact_root: self.artifacts.root().to_path_buf(),
            evidence,
        })
    }
}

impl Store {
    pub fn investigator_admission(
        &self,
        command: &Envelope,
    ) -> Result<InvestigatorAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        core::validate(command)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? {
                return Err(LabError::Conflict(
                    "command ID already binds a different request".into(),
                ));
            }
            return Ok(InvestigatorAdmission::Retained(receipt));
        }
        let info = self.info()?;
        if command
            .expected_head
            .as_ref()
            .is_some_and(|head| head != &info.head)
        {
            return Err(LabError::Conflict("expected head changed".into()));
        }
        let reader = SqlReader(&self.connection);
        let bindings = core::capture(command, &reader)?;
        let context = RetainedContextSnapshot::capture(&reader, &bindings.context)?;
        Ok(InvestigatorAdmission::Pending(InvestigatorSnapshot {
            command: command.clone(),
            generation: info.generation,
            artifacts: self.artifacts.clone(),
            private_artifacts: self.private_artifacts.clone(),
            bindings,
            context,
        }))
    }

    pub fn execute_investigator(
        &mut self,
        verified: VerifiedInvestigatorCommand,
    ) -> Result<crate::Receipt, LabError> {
        if read_info(&self.connection)?.generation != verified.generation
            || self.artifacts.root() != verified.artifact_root
        {
            return Err(LabError::Conflict(
                "investigator capability belongs to another store".into(),
            ));
        }
        self.execute_investigator_bound(&verified.command, &verified.evidence)
    }
}

pub(crate) fn replay(
    command: &Envelope,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    private_artifacts: &ArtifactStore,
) -> Result<lab_core::Transition, LabError> {
    let bindings = core::capture(command, reader)?;
    let context = RetainedContextSnapshot::capture(reader, &bindings.context)?;
    let evidence = derive(command, bindings, &context, artifacts, private_artifacts)?;
    core::decide(command, reader, &evidence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continuation_formats_are_the_existing_exact_adapter_formats() {
        assert_eq!(
            core::route_identity("anthropic_direct").unwrap(),
            ("claude-fable-5-1", "anthropic_messages_v1")
        );
        assert_eq!(
            core::route_identity("openrouter_inferencenet").unwrap(),
            ("moonshotai/kimi-k3", "openai_chat_v1")
        );
        assert!(core::route_identity("openrouter").is_err());
    }

    #[test]
    fn documents_reject_unknown_fields_duplicate_keys_and_route_substitution() {
        let expected = json!({"schema_version":1,"route":"anthropic_direct"});
        assert!(matches_document(
            br#"{"route":"anthropic_direct","schema_version":1}"#,
            &expected
        )
        .is_ok());
        for bytes in [
            br#"{"schema_version":1,"route":"anthropic_direct","verified":true}"#.as_slice(),
            br#"{"schema_version":1,"route":"anthropic_direct","route":"anthropic_direct"}"#
                .as_slice(),
            br#"{"schema_version":1,"route":"openrouter_inferencenet"}"#.as_slice(),
        ] {
            assert!(matches_document(bytes, &expected).is_err());
        }
    }
}
