//! A timely, attributed observation from the enrolled local calibration sidecar.
/// Only this module can construct this value, after authenticating the live
/// peer and its complete response, or reopening the exact committed status.
/// It is deliberately not deserializable.
pub(crate) struct Observation {
    query: Vec<u8>,
    reply: Vec<u8>,
    generation: String,
    selection_sha256: String,
    attempt_id: String,
    observed_monotonic_ns: u64,
}
impl Observation {
    pub(crate) fn reopen_terminal(
        store: &crate::Store,
        attempt_id: &str,
    ) -> Result<Self, lab_core::LabError> {
        let (query, reply, generation, selection_sha256, observed_monotonic_ns) =
            super::calibration_phases::retained_status(store, attempt_id)?;
        Ok(Self {
            query,
            reply,
            generation,
            selection_sha256,
            observed_monotonic_ns,
            attempt_id: attempt_id.into(),
        })
    }
    pub(crate) fn query(&self) -> &[u8] {
        &self.query
    }
    pub(crate) fn reply(&self) -> &[u8] {
        &self.reply
    }
    pub(crate) fn generation(&self) -> &str {
        &self.generation
    }
    pub(crate) fn selection_sha256(&self) -> &str {
        &self.selection_sha256
    }
    pub(crate) fn attempt_id(&self) -> &str {
        &self.attempt_id
    }
    pub(crate) fn observed_monotonic_ns(&self) -> u64 {
        self.observed_monotonic_ns
    }
}

/// Prepared from the retained start and a previously received create reply.
/// Blocking socket reads take place after the caller releases the Store.
#[cfg(target_os = "linux")]
mod linux {
    use super::Observation;
    use crate::activation::calibration_target::CalibrationPeer;
    use crate::modal_sidecar::{monotonic_ns, IoOutcome};
    use crate::{request_hash, storage, SqlReader, Store};
    use lab_core::calibration_admission::Stage;
    use lab_core::{execution, sandbox, Envelope, LabError};
    use serde_json::{json, Value};

    fn refused() -> LabError {
        LabError::Conflict(
            "calibration read lacks its original sender or complete timely reply".into(),
        )
    }

    pub(crate) struct Read {
        body: Value,
        attempt_id: String,
        generation: String,
        request_pin: String,
        sender_pin: String,
    }

    impl Read {
        pub(crate) fn prepare(
            store: &Store,
            consume: &Envelope,
            create_original_sha256: &str,
        ) -> Result<Self, LabError> {
            lab_core::validate_digest(create_original_sha256)?;
            let receipt = store.receipt(&consume.command_id)?.ok_or_else(refused)?;
            let pin = receipt.outcome["calibration_ticket_sha256"]
                .as_str()
                .ok_or_else(refused)?;
            let ticket = store.archived_calibration_ticket(pin)?;
            let rows = SqlReader(&store.connection);
            let (_, attempt) = execution::attempt(&rows, &ticket.attempt_id)?;
            let generation = store.info()?.generation;
            if consume != &ticket.prepare(Stage::ConsumeStart, consume.preconditions.clone())?
                || request_hash(consume)? != receipt.request_hash
                || ticket.generation != generation
                || attempt.status != execution::AttemptStatus::StartConsumed
                || attempt.execution_id != ticket.execution_id
                || attempt.worker_id.as_deref() != Some(&ticket.worker_id)
                || attempt.consumption_command_id.as_deref() != Some(&consume.command_id)
            {
                return Err(refused());
            }
            let raw = store
                .private_archives
                .read(create_original_sha256)
                .map_err(storage)?;
            let create = lab_core::decode_record_json(&raw)?;
            if create["schema"] != "catechism-calibration-create-original/1"
                || create["state"] != "created"
                || create["calibration_ticket_sha256"] != pin
                || create["attempt_id"] != ticket.attempt_id
                || create["selection_sha256"] != ticket.request_sha256
                || create["consumption_head"] != receipt.head
                || create["consumption_sequence"] != receipt.sequence
                || create["consumption_request_hash"] != receipt.request_hash
            {
                return Err(refused());
            }
            let sender_pin = create["sender_selection_sha256"]
                .as_str()
                .ok_or_else(refused)?
                .to_owned();
            lab_core::validate_digest(&sender_pin)?;
            let sandbox_id = create["sandbox_id"]
                .as_str()
                .filter(|id| id.starts_with("sb-"))
                .ok_or_else(refused)?;
            lab_core::validate_id(sandbox_id)?;
            let task = sandbox::created_task_identity(&rows, &ticket.attempt_id)?;
            if task
                .as_ref()
                .is_some_and(|binding| binding.sandbox_id != sandbox_id)
            {
                return Err(refused());
            }
            let body = json!({
                "schema":"catechism-calibration-observer-query/1",
                "ticket":{"authority_generation":generation,"execution_id":ticket.execution_id,
                    "attempt_id":ticket.attempt_id,"worker_id":ticket.worker_id,"consumption_command_id":consume.command_id,
                    "calibration_ticket_sha256":pin,"specification_sha256":ticket.specification_sha256,
                    "instrument_sha256":ticket.instrument_sha256,"request_sha256":ticket.request_sha256},
                "consumption":{"command":consume,"receipt":receipt}, "create_original_sha256":create_original_sha256,
                "sandbox_id":sandbox_id,"expected_task_id":task.map(|owned|owned.task_id)
            });
            Ok(Self {
                body,
                attempt_id: ticket.attempt_id,
                generation,
                request_pin: ticket.request_sha256,
                sender_pin,
            })
        }

        pub(crate) fn receive(mut self, peer: &CalibrationPeer) -> Result<Observation, LabError> {
            if peer.selection_sha256() != self.sender_pin {
                return Err(refused());
            }
            let deadline = monotonic_ns()?
                .checked_add(30_000_000_000)
                .ok_or_else(refused)?;
            self.body["deadline_monotonic_ns"] = json!(deadline);
            let query = lab_core::canonical_record_bytes(&self.body)?;
            if query.len() > 65536 {
                return Err(refused());
            }
            let socket = peer.connect(deadline)?;
            let mut packet = Vec::with_capacity(query.len() + 4);
            packet.extend_from_slice(&(query.len() as u32).to_be_bytes());
            packet.extend_from_slice(&query);
            if socket.write(&packet, deadline) != packet.len() {
                return Err(refused());
            }
            let (framed, fds, outcome) = socket.read_frame_fd(32 * 1024 * 1024, deadline, true);
            if outcome != IoOutcome::ResponseComplete || !fds.is_empty() {
                return Err(refused());
            }
            peer.check()?;
            let observed_monotonic_ns = monotonic_ns()?;
            if observed_monotonic_ns >= deadline {
                return Err(refused());
            }
            Ok(Observation {
                query,
                reply: framed[4..].to_vec(),
                generation: self.generation,
                selection_sha256: self.request_pin,
                attempt_id: self.attempt_id,
                observed_monotonic_ns,
            })
        }
    }
}
#[cfg(target_os = "linux")]
pub(crate) use linux::Read;
