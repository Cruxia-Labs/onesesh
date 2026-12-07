//! Collection-only recovery of a previously consumed tiny operation. This
//! reconstructs no StartPermit and cannot authorize another numerical launch.
use crate::{
    execution::{self, StartTicket, TinyInvocation},
    local::{self, LocalCompletion, LocalReport},
    request_hash, storage, Receipt, SqlReader, Store,
};
use lab_artifacts::ArtifactStore;
use lab_core::{
    execution::{AttemptData, AttemptStatus, ExecutionData, Inputs, ResourceClass},
    Envelope, LabError,
};
use std::collections::BTreeMap;

pub enum TinyRecoveryAdmission {
    Retained(Receipt),
    Pending(TinyRecoverySnapshot),
}

pub struct TinyRecoverySnapshot {
    archived: BTreeMap<String, Vec<u8>>,
    ticket: StartTicket,
    inputs: Inputs,
    artifacts: ArtifactStore,
    collection: Envelope,
}

/// Trusted embedding code supplies a fixed read-only reconciler, not caller
/// JSON or a generic public result-verification flag. No start method exists.
pub struct TinyCollectionPermit {
    invocation: TinyInvocation,
    artifacts: ArtifactStore,
    collection: Envelope,
}

fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn conflict(message: &str) -> LabError {
    LabError::Conflict(message.into())
}

pub fn collection_command(consume: &Envelope, receipt: &Receipt) -> Result<Envelope, LabError> {
    lab_core::validate_envelope(consume)?;
    if consume.command_type != "attempt.consume_start"
        || receipt.command_id != consume.command_id
        || receipt.request_hash != request_hash(consume)?
    {
        return Err(invalid(
            "tiny collection requires exact retained consumption",
        ));
    }
    let attempt = consume
        .payload
        .get("attempt_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| invalid("tiny attempt unavailable"))?;
    let key = format!("attempt:{attempt}");
    let version = consume
        .preconditions
        .get(&key)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| invalid("tiny attempt version unavailable"))?;
    let identity = format!(
        "tinycollect-{}",
        sagrada_lab::sha256(
            format!(
                "local-tiny-collection-v1\0{}\0{}",
                consume.command_id, receipt.request_hash
            )
            .as_bytes()
        )
    );
    Ok(Envelope {
        schema_version: 2,
        command_id: identity.clone(),
        expected_head: None,
        preconditions: BTreeMap::from([
            (key, version),
            (format!("local_collection:{identity}"), 0),
        ]),
        command_type: "attempt.collect_local".into(),
        payload: serde_json::json!({"attempt_id":attempt,"collection_id":identity}),
    })
}

impl TinyRecoverySnapshot {
    /// A supervised Catechism verifier can inspect a saved result after a lost
    /// response. It has no start ticket capability or access to archived inputs.
    pub fn verify_catechism_completion(
        self,
        verify: impl FnOnce(execution::StartInvocation) -> Result<LocalReport, LabError>,
    ) -> Result<(Envelope, LocalCompletion), LabError> {
        let Inputs::Objects { request_sha256, instrument_sha256, resource_class: ResourceClass::Cpu, .. } = &self.inputs
            else { return Err(invalid("Expected owned Catechism CPU inputs")); };
        if !self.archived.is_empty() || self.ticket.operating_policy.is_some()
            || *instrument_sha256 != local::catechism_learn_instrument_sha256()? {
            return Err(invalid("Expected the supervised Catechism proof instrument"));
        }
        let invocation = execution::StartInvocation {
            ticket: self.ticket.clone(),
            request_bytes: self.artifacts.read(request_sha256).map_err(storage)?,
        };
        let report = verify(invocation)?;
        Ok((self.collection, local::complete(&self.ticket, &self.artifacts, report)?))
    }
    /// Owned input verification occurs outside the writer. Existing obligations
    /// may be reconciled after pause or grant revocation without a new exposure.
    pub fn verify(self) -> Result<TinyCollectionPermit, LabError> {
        let Inputs::Objects { request_sha256, .. } = &self.inputs else {
            return Err(invalid("tiny recovery inputs unavailable"));
        };
        let request = self.artifacts.read(request_sha256).map_err(storage)?;
        let owned = execution::verify_tiny_inputs(&self.inputs, &self.artifacts, Some(&request), &self.archived)?
            .ok_or_else(|| invalid("consumed operation is not a tiny profile"))?;
        Ok(TinyCollectionPermit {
            invocation: TinyInvocation {
                ticket: self.ticket,
                request_bytes: request,
                instrument: owned.instrument,
                input_blobs: owned.input_blobs,
                // Recovery observes an existing effect; it cannot issue a new
                // process-start deadline or renew an expired consumed permit.
                start_deadline: None,
                resource_guard: None,
            },
            artifacts: self.artifacts,
            collection: self.collection,
        })
    }
}

impl TinyCollectionPermit {
    pub fn release_sha256(&self) -> &str {
        &self.invocation.instrument.adapter_release_sha256
    }
    /// Collection-only administrative path. The trusted embedding must verify
    /// the selected external decision against retained evidence and its issuer.
    /// No public command accepts a caller-supplied decision as proof.
    pub fn verify_supervised_no_start(
        self,
        verifier: impl FnOnce(&TinyInvocation) -> Result<local::SupervisedNoStart, LabError>,
    ) -> Result<(Envelope, LocalCompletion), LabError> {
        let decision = verifier(&self.invocation)?;
        let completion = local::adjudicated_no_start(&self.invocation.ticket, &self.artifacts, decision)?;
        Ok((self.collection, completion))
    }

    pub fn verify_completed(
        self,
        reconciler: impl FnOnce(TinyInvocation) -> Result<LocalReport, LabError>,
    ) -> Result<(Envelope, LocalCompletion), LabError> {
        let ticket = self.invocation.ticket.clone();
        let report = reconciler(self.invocation)?;
        Ok((
            self.collection,
            local::complete(&ticket, &self.artifacts, report)?,
        ))
    }
}

impl Store {
    /// Reconstruct collection admission from the original, verified event.
    /// An administrative adjudicator never supplies a replacement envelope.
    pub fn tiny_recovery_by_start(
        &self, id: &str, sequence: u64, hash: &str,
    ) -> Result<TinyRecoveryAdmission, LabError> {
        lab_core::validate_id(id)?;
        lab_core::validate_digest(hash)?;
        let raw: String = self.connection.query_row(
            "SELECT event_json FROM events WHERE command_id=?1 AND sequence=?2 AND request_hash=?3 AND length(event_json)<=1048576",
            rusqlite::params![id, i64::try_from(sequence).map_err(|_| invalid("invalid start sequence"))?, hash], |r| r.get(0),
        ).map_err(|_| conflict("original tiny start event unavailable"))?;
        let event: crate::Event = serde_json::from_str(&raw).map_err(storage)?;
        if event.command.command_id != id || event.sequence != sequence
            || event.request_hash != hash || request_hash(&event.command)? != hash {
            return Err(conflict("original tiny start identity differs"));
        }
        self.tiny_recovery_admission(&event.command)
    }

    pub fn tiny_recovery_admission(
        &self,
        consume: &Envelope,
    ) -> Result<TinyRecoveryAdmission, LabError> {
        lab_core::validate_envelope(consume)?;
        if consume.command_type != "attempt.consume_start" {
            return Err(invalid(
                "tiny reconciliation requires an original consume command",
            ));
        }
        let receipt = self
            .receipt(&consume.command_id)?
            .ok_or_else(|| conflict("no retained consumption; no recovery or launch inferred"))?;
        if receipt.request_hash != request_hash(consume)? {
            return Err(conflict("recovery consumption identity differs"));
        }
        let collect = collection_command(consume, &receipt)?;
        if let Some(retained) = self.receipt(&collect.command_id)? {
            if retained.request_hash != request_hash(&collect)? {
                return Err(conflict("retained tiny collection identity differs"));
            }
            return Ok(TinyRecoveryAdmission::Retained(retained));
        }
        let attempt_id = consume
            .payload
            .get("attempt_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid("tiny attempt unavailable"))?;
        let worker_id = consume
            .payload
            .get("worker_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid("tiny worker unavailable"))?;
        let attempt = self
            .entity(&format!("attempt:{attempt_id}"))?
            .ok_or_else(|| conflict("tiny recovery attempt unavailable"))?;
        let a: AttemptData = serde_json::from_value(attempt.data.clone()).map_err(storage)?;
        if a.attempt_id != attempt_id
            || a.status != AttemptStatus::StartConsumed
            || a.collection_id.is_some()
            || a.worker_id.as_deref() != Some(worker_id)
            || a.consumption_command_id.as_deref() != Some(consume.command_id.as_str())
            || receipt.outcome.get("status").and_then(|v| v.as_str()) != Some("start_consumed")
            || receipt.outcome.get("attempt_id").and_then(|v| v.as_str()) != Some(attempt_id)
            || receipt.outcome.get("worker_id").and_then(|v| v.as_str()) != Some(worker_id)
        {
            return Err(conflict(
                "tiny recovery does not bind a consumed uncollected attempt",
            ));
        }
        let execution = self
            .entity(&format!("execution:{}", a.execution_id))?
            .ok_or_else(|| conflict("tiny recovery execution unavailable"))?;
        let e: ExecutionData = serde_json::from_value(execution.data.clone()).map_err(storage)?;
        if e.resource_class != ResourceClass::Cpu
            || e.current_attempt_id != attempt_id
            || e.execution_id != a.execution_id
        {
            return Err(conflict("tiny recovery must retain current CPU ownership"));
        }
        let inputs = Inputs::Objects {
            specification_sha256: e.specification_sha256,
            instrument_sha256: e.instrument_sha256,
            request_sha256: e.request_sha256,
            grant_bindings: e.grant_bindings,
            resource_class: e.resource_class,
            source_model: e.source_model,
        };
        Ok(TinyRecoveryAdmission::Pending(TinyRecoverySnapshot {
            archived: execution::capture_tiny_archive_inputs(
                &inputs, &SqlReader(&self.connection), &self.artifacts, &self.private_archives, true,
            )?,
            ticket: StartTicket {
                schema_version: 1,
                operating_policy: lab_core::operating_policy::consumed(&SqlReader(&self.connection), attempt_id)?,
                authority_generation: self.info()?.generation,
                attempt_id: attempt_id.into(),
                worker_id: worker_id.into(),
                consumption_command_id: consume.command_id.clone(),
                consumption_sequence: receipt.sequence,
                attempt,
                execution,
            },
            inputs,
            artifacts: self.artifacts.clone(),
            collection: collect,
        }))
    }
}
