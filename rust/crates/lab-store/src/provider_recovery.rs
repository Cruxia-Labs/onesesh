//! Collection-only recovery of a fixed provider bridge. No constructor here
//! returns a StartPermit or makes a missing acknowledgement safe to resend.
use crate::{
    execution::StartTicket,
    provider::{self, ProviderCompletion, ProviderInvocation, ProviderReport},
    request_hash, storage, Receipt, SqlReader, Store,
};
use lab_artifacts::ArtifactStore;
use lab_core::{
    execution::{AttemptData, ExecutionData},
    investigator::InvestigatorRequestData,
    provider::ProviderInstrument,
    Envelope, LabError,
};
use std::collections::BTreeMap;

/// Unreleased bridge derivation v2 separates stable ownership CAS from mutable
/// accounting. The consumption receipt and command-ID domain remain unchanged.
pub const COLLECTION_DERIVATION_VERSION: u32 = 2;

pub enum ProviderRecoveryAdmission {
    Retained(Receipt),
    Pending(ProviderRecoverySnapshot),
}
pub struct ProviderRecoverySnapshot {
    ticket: StartTicket,
    owner: lab_core::Entity,
    investigator: lab_core::Entity,
    artifacts: ArtifactStore,
    private_artifacts: ArtifactStore,
    publisher: Option<crate::provider_storage::ProviderPublisher>,
    collection: Envelope,
}
pub struct ProviderCollectionPermit {
    invocation: ProviderInvocation,
    private_artifacts: ArtifactStore,
    publisher: Option<crate::provider_storage::ProviderPublisher>,
    collection: Envelope,
}
fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn conflict(message: &str) -> LabError {
    LabError::Conflict(message.into())
}

/// Stable ownership versions come from the original consumption receipt, never
/// from a later recapture. The receipt's execution version remains historical
/// evidence but is not collection CAS: current accounting is read atomically.
pub fn collection_command(consume: &Envelope, receipt: &Receipt) -> Result<Envelope, LabError> {
    lab_core::validate_envelope(consume)?;
    if consume.command_type != "attempt.consume_start"
        || receipt.command_id != consume.command_id
        || receipt.request_hash != request_hash(consume)?
        || receipt
            .outcome
            .get("status")
            .and_then(serde_json::Value::as_str)
            != Some("start_consumed")
    {
        return Err(invalid(
            "provider collection requires exact retained consumption",
        ));
    }
    let attempt = consume
        .payload
        .get("attempt_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("provider attempt unavailable"))?;
    let worker = consume
        .payload
        .get("worker_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("provider worker unavailable"))?;
    if receipt
        .outcome
        .get("attempt_id")
        .and_then(serde_json::Value::as_str)
        != Some(attempt)
        || receipt
            .outcome
            .get("worker_id")
            .and_then(serde_json::Value::as_str)
            != Some(worker)
    {
        return Err(invalid("provider consumption outcome attribution differs"));
    }
    let mut preconditions: BTreeMap<String, u64> = serde_json::from_value(
        receipt
            .outcome
            .get("provider_collection_preconditions")
            .cloned()
            .ok_or_else(|| invalid("provider consumption lacks frozen collection versions"))?,
    )
    .map_err(|_| invalid("provider collection versions are invalid"))?;
    let expected_attempt = consume
        .preconditions
        .get(&format!("attempt:{attempt}"))
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| invalid("provider consumed attempt version unavailable"))?;
    if preconditions.len() != 4
        || preconditions.get(&format!("attempt:{attempt}")) != Some(&expected_attempt)
        || preconditions
            .values()
            .any(|v| *v == 0 || *v > i64::MAX as u64)
        || [
            "attempt:",
            "execution:",
            "investigator_session:",
            "investigator_request:",
        ]
        .iter()
        .any(|prefix| {
            preconditions
                .keys()
                .filter(|k| k.starts_with(*prefix))
                .count()
                != 1
        })
    {
        return Err(invalid(
            "provider collection frozen ownership is incomplete",
        ));
    }
    preconditions.retain(|key, _| !key.starts_with("execution:"));
    let identity = format!(
        "providercollect-{}",
        sagrada_lab::sha256(
            format!(
                "provider-collection-v1\0{}\0{}",
                consume.command_id, receipt.request_hash
            )
            .as_bytes()
        )
    );
    preconditions.insert(format!("provider_collection:{identity}"), 0);
    let command = Envelope {
        schema_version: 2,
        command_id: identity.clone(),
        expected_head: None,
        preconditions,
        command_type: "attempt.collect_provider".into(),
        payload: serde_json::json!({"attempt_id":attempt,"collection_id":identity}),
    };
    lab_core::validate_envelope(&command)?;
    Ok(command)
}

impl ProviderRecoverySnapshot {
    /// This checks retained original bytes without checking current grants or
    /// modes. No new evidence exposure or outbound request is authorized.
    pub fn verify(self) -> Result<ProviderCollectionPermit, LabError> {
        let execution: ExecutionData =
            serde_json::from_value(self.ticket.execution.data.clone()).map_err(storage)?;
        let owner: InvestigatorRequestData =
            serde_json::from_value(self.owner.data.clone()).map_err(storage)?;
        let request = (if owner.prepared_turn_id.is_some() {
            &self.private_artifacts
        } else {
            &self.artifacts
        })
        .read(&execution.request_sha256)
        .map_err(storage)?;
        if request.len() as u64 != owner.request_bytes
            || sagrada_lab::sha256(&request) != owner.request_sha256
        {
            return Err(invalid("provider recovery original request differs"));
        }
        let spec = lab_core::decode_record_json(
            &self
                .artifacts
                .read(&execution.specification_sha256)
                .map_err(storage)?,
        )?;
        if spec
            != serde_json::json!({"schema_version":1,"kind":"investigator_provider_v1",
            "route":owner.route,"model":owner.model,"continuation_format":owner.continuation_format,
            "request_sha256":owner.request_sha256})
        {
            return Err(invalid("provider recovery specification differs"));
        }
        let instrument = lab_core::provider::decode_instrument(
            &self
                .artifacts
                .read(&execution.instrument_sha256)
                .map_err(storage)?,
        )?
        .ok_or_else(|| invalid("legacy in-process fixture has no bridge recovery"))?;
        if instrument.route != owner.route
            || instrument.model != owner.model
            || instrument.continuation_format != owner.continuation_format
        {
            return Err(invalid("provider recovery bridge route differs"));
        }
        Ok(ProviderCollectionPermit {
            invocation: ProviderInvocation {
                provider_guard: None,
                ticket: self.ticket,
                request_bytes: request,
                investigator_session: self.investigator,
                investigator_request: self.owner,
                instrument: Some(instrument),
                start_deadline: None,
            },
            private_artifacts: self.private_artifacts,
            publisher: self.publisher,
            collection: self.collection,
        })
    }
}
impl ProviderCollectionPermit {
    pub fn instrument(&self) -> &ProviderInstrument {
        self.invocation
            .instrument
            .as_ref()
            .expect("fixed instrument verified by private constructor")
    }
    /// The trusted reconciler may inspect/normalize retained acknowledgement;
    /// it must not invoke transport. The invocation deliberately lacks a start deadline.
    pub fn verify_completed(
        self,
        reconciler: impl FnOnce(ProviderInvocation) -> Result<ProviderReport, LabError>,
    ) -> Result<(Envelope, ProviderCompletion), LabError> {
        crate::provider_storage::before_callback(&self.private_artifacts,self.publisher.as_ref(),&self.invocation)?;
        let report = reconciler(self.invocation.clone())?;
        Ok((
            self.collection,
            provider::complete(&self.invocation, &self.private_artifacts, self.publisher.as_ref(), report)?,
        ))
    }
}
impl Store {
    pub fn provider_recovery_admission(
        &self,
        consume: &Envelope,
    ) -> Result<ProviderRecoveryAdmission, LabError> {
        lab_core::validate_envelope(consume)?;
        let receipt = self
            .receipt(&consume.command_id)?
            .ok_or_else(|| conflict("no retained provider consumption; no launch inferred"))?;
        let collection = collection_command(consume, &receipt)?;
        if let Some(receipt) = self.provider_collection_receipt(&collection)? {
            return Ok(ProviderRecoveryAdmission::Retained(receipt));
        }
        let captured = lab_core::provider::capture(&collection, &SqlReader(&self.connection))?;
        let session: lab_core::investigator::InvestigatorSessionData =
            serde_json::from_value(captured.investigator.data.clone()).map_err(storage)?;
        if session.response_state.is_some() || session.last_provider_collection_id.is_some() {
            return Err(conflict(
                "prior provider observation cannot be upgraded by bridge recovery",
            ));
        }
        let attempt: AttemptData =
            serde_json::from_value(captured.attempt.data.clone()).map_err(storage)?;
        let worker = consume
            .payload
            .get("worker_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid("provider recovery worker unavailable"))?;
        if attempt.worker_id.as_deref() != Some(worker)
            || attempt.consumption_command_id.as_deref() != Some(consume.command_id.as_str())
        {
            return Err(conflict(
                "provider recovery does not own the consumed attempt",
            ));
        }
        let execution: ExecutionData = serde_json::from_value(captured.execution.data.clone()).map_err(storage)?;
        let instrument = lab_core::provider::decode_instrument(
            &self.artifacts.read(&execution.instrument_sha256).map_err(storage)?)?;
        let publisher = self.provider_publication(&execution.execution_id,
            instrument.as_ref().is_some_and(|i| i.transport_profile == lab_core::provider::LIVE_TRANSPORT_PROFILE))?;
        Ok(ProviderRecoveryAdmission::Pending(
            ProviderRecoverySnapshot {
                ticket: StartTicket {
                    schema_version: 1,
                    operating_policy: lab_core::operating_policy::consumed(&SqlReader(&self.connection), &attempt.attempt_id)?,
                    authority_generation: self.info()?.generation,
                    attempt_id: attempt.attempt_id,
                    worker_id: worker.into(),
                    consumption_command_id: consume.command_id.clone(),
                    consumption_sequence: receipt.sequence,
                    attempt: captured.attempt,
                    execution: captured.execution,
                },
                owner: captured.request,
                investigator: captured.investigator,
                artifacts: self.artifacts.clone(),
                private_artifacts: self.private_artifacts.clone(),
                publisher,
                collection,
            },
        ))
    }
}
