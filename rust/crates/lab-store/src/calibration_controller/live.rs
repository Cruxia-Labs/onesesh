use super::{Enrollment, ObservationState, ReadReport, SendReport};
use crate::activation::calibration_target::{CalibrationPeer, CalibrationSourceChallenge};
use crate::execution::{
    calibration_start::{CalibrationAdmission, CalibrationPermit},
    ExecutionAdmission, ExecutionSnapshot, VerifiedExecutionCommand,
};
use crate::sandbox::calibration_observer_peer as observer;
use crate::{root_observation, storage, systemd_identity::Cancellation, Receipt, Store};
use lab_artifacts::ArchiveStore;
use lab_core::{
    calibration_admission::{Stage, Ticket},
    Envelope, LabError,
};
use serde::Deserialize;
use std::{
    fs::File,
    sync::{Arc, Weak},
};

#[path = "lookup.rs"]
mod lookup;
pub use lookup::Lookup;
#[path = "readiness.rs"]
mod readiness;

fn check(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Conflict(
            "calibration controller evidence or owner differs".into(),
        ))
    }
}

fn same_writer(writer: &Weak<File>, store: &Store) -> Result<(), LabError> {
    check(writer.ptr_eq(&Arc::downgrade(&store._writer_lock)))
}

#[derive(Clone)]
pub struct Controller {
    writer: Weak<File>,
    ticket: Ticket,
    enrollment: Enrollment,
    peer: Arc<CalibrationPeer>,
}

impl Controller {
    /// Only the private opener supplies this enrollment. Observe the service
    /// and verify the scope before enabling the Store's narrow ticket handler.
    pub fn open(store: &mut Store, enrollment: &Enrollment) -> Result<Self, LabError> {
        for pin in [
            &enrollment.ticket_sha256,
            &enrollment.prior_activation_id,
            &enrollment.source_window.sha256,
            &enrollment.provider_wire.sha256,
        ] {
            lab_core::validate_digest(pin)?;
        }
        let scope = store.calibration_scope().ok_or_else(|| {
            LabError::Conflict("calibration episode has not been privately opened".into())
        })?;
        let t = store.archived_calibration_ticket(&enrollment.ticket_sha256)?;
        check(
            t.generation == store.info()?.generation
                && t.investigation_id == scope.investigation_id()
                && t.budget_id == scope.budget_id()
                && t.scope_id == scope.scope_id()
                && t.execution_id == scope.execution_id()
                && t.attempt_id == scope.attempt_id()
                && scope.input_grants().iter().map(|g| &g.sha256).eq([
                    &t.specification_sha256,
                    &t.instrument_sha256,
                    &t.request_sha256,
                    &t.plan_sha256,
                ]),
        )?;
        let (wire, _) = root_observation::protected_config(&enrollment.provider_wire.path, 32768)?;
        check(sagrada_lab::sha256(&wire) == enrollment.provider_wire.sha256)?;
        let peer =
            CalibrationPeer::acquire(store, &t, &enrollment.target, &wire, &Cancellation::new())?;
        store.bind_private_calibration_ticket(&enrollment.ticket_sha256)?;
        Ok(Self {
            writer: Arc::downgrade(&store._writer_lock),
            ticket: t,
            enrollment: enrollment.clone(),
            peer: Arc::new(peer),
        })
    }

    fn shape(&self, c: &Envelope, stage: Stage) -> Result<(), LabError> {
        check(self.ticket.prepare(stage, c.preconditions.clone())? == *c)
    }

    /// Submit/claim use ordinary snapshot verification and transactional commit.
    pub fn admit(&self, store: &Store, c: &Envelope) -> Result<ExecutionAdmission, LabError> {
        same_writer(&self.writer, store)?;
        let stage = Stage::from_command(c)?;
        check(matches!(stage, Stage::Submit | Stage::Claim))?;
        self.shape(c, stage)?;
        store.execution_admission(c)
    }

    pub fn start(
        &self,
        store: &Store,
        claim: Envelope,
        consume: Envelope,
    ) -> Result<Start, LabError> {
        same_writer(&self.writer, store)?;
        self.shape(&claim, Stage::Claim)?;
        self.shape(&consume, Stage::ConsumeStart)?;
        let old = store
            .receipt(&claim.command_id)?
            .ok_or_else(|| LabError::Conflict("calibration has no committed claim".into()))?;
        check(
            old.request_hash == lab_core::request_hash(&claim)?
                && old.outcome["calibration_ticket_sha256"] == self.enrollment.ticket_sha256,
        )?;
        match store.execution_admission(&consume)? {
            ExecutionAdmission::Retained(receipt) => {
                check(
                    receipt.outcome["calibration_ticket_sha256"] == self.enrollment.ticket_sha256,
                )?;
                Ok(Start::Retained(receipt))
            }
            ExecutionAdmission::Pending(snapshot) => Ok(Start::Pending(Preparation {
                control: self.clone(),
                claim,
                snapshot,
            })),
        }
    }

    pub fn read(
        &self,
        store: &Store,
        consume: &Envelope,
        create_sha256: &str,
    ) -> Result<Read, LabError> {
        same_writer(&self.writer, store)?;
        self.shape(consume, Stage::ConsumeStart)?;
        let request = observer::Read::prepare(store, consume, create_sha256)?;
        Ok(Read {
            control: self.clone(),
            request,
        })
    }

    /// Reopen the committed terminal observation locally even after the source
    /// window closes. This operation never re-contacts the provider.
    pub fn collect(&self, store: &mut Store) -> Result<Receipt, LabError> {
        same_writer(&self.writer, store)?;
        store.collect_retained_calibration(&self.ticket.attempt_id)
    }
}

pub enum Start {
    Retained(Receipt),
    Pending(Preparation),
}
pub struct Preparation {
    control: Controller,
    claim: Envelope,
    snapshot: ExecutionSnapshot,
}
pub struct Verified {
    control: Controller,
    claim: Envelope,
    verified: VerifiedExecutionCommand,
}
impl Preparation {
    pub fn verify(self) -> Result<Verified, LabError> {
        // Outside the Store lock. A stale coordinator/sender pairing must fail
        // before an observation challenge or irreversible start is issued.
        self.control.verify_sender_session()?;
        Ok(Verified {
            control: self.control,
            claim: self.claim,
            verified: self.snapshot.verify()?,
        })
    }
}
pub struct Challenge {
    verified: Verified,
    source: CalibrationSourceChallenge,
}
impl Verified {
    pub fn challenge(self, store: &Store) -> Result<Challenge, LabError> {
        same_writer(&self.control.writer, store)?;
        let source = store.issue_calibration_source(
            &self.verified,
            &self.claim,
            &self.control.peer,
            &self.control.enrollment.source_window,
            &self.control.enrollment.prior_activation_id,
        )?;
        Ok(Challenge {
            verified: self,
            source,
        })
    }
}
impl Challenge {
    /// The enrolled administrative observer reads the protected challenge
    /// from its mailbox. This projection lets a supervisor correlate that read.
    pub fn record(&self) -> Result<serde_json::Value, LabError> {
        lab_core::decode_record_json(&self.source.challenge().bytes()?)
    }

    pub fn nonce(&self) -> &str {
        self.source.challenge().nonce()
    }
    pub fn expired(&self) -> Result<bool, LabError> {
        self.source.expired()
    }
    /// Re-run ordinary input verification after the observer answers. It is
    /// still the original immutable command at the challenge's original head.
    pub fn refresh(&self, store: &Store) -> Result<ExecutionAdmission, LabError> {
        same_writer(&self.verified.control.writer, store)?;
        let admission = store.execution_admission(self.verified.verified.calibration_command())?;
        match &admission {
            ExecutionAdmission::Retained(r) => {
                check(
                    r.outcome["calibration_ticket_sha256"]
                        == self.verified.control.enrollment.ticket_sha256,
                )?;
            }
            ExecutionAdmission::Pending(_) => {
                check(!self.expired()? && store.info()?.head == self.source.challenge().head)?;
            }
        }
        Ok(admission)
    }
    /// This readiness check neither consumes the challenge nor interprets the
    /// observer's facts. Consumption still verifies the original independently.
    pub fn observation_available(&self) -> Result<bool, LabError> {
        let path = std::path::Path::new(crate::replacement_storage::cloud_fence::INBOX)
            .join(format!("{}.json", self.nonce()));
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(LabError::Storage(
                "calibration source mailbox unavailable".into(),
            )),
            Ok(_) => {
                root_observation::protected_mailbox_file(
                    &path,
                    crate::replacement_fence_wire::MAX_OBSERVATION,
                    unsafe { libc::getegid() },
                )?;
                Ok(true)
            }
        }
    }
    pub fn consume_refreshed(
        &self,
        store: &mut Store,
        verified: VerifiedExecutionCommand,
    ) -> Result<Dispatch, LabError> {
        same_writer(&self.verified.control.writer, store)?;
        check(verified.calibration_command() == self.verified.verified.calibration_command())?;
        match store.consume_calibration_start(
            verified,
            &self.verified.claim,
            &self.source,
            self.verified.control.peer.clone(),
        )? {
            CalibrationAdmission::Retained(receipt) => Ok(Dispatch::Retained(receipt)),
            CalibrationAdmission::Fresh { receipt, permit } => Ok(Dispatch::Fresh {
                receipt,
                permit: Permit {
                    owned: permit,
                    archives: store.private_archives.clone(),
                },
            }),
        }
    }
}

pub enum Dispatch {
    Retained(Receipt),
    Fresh { receipt: Receipt, permit: Permit },
}
pub struct Permit {
    owned: CalibrationPermit,
    archives: ArchiveStore,
}
impl Permit {
    /// No Store or DB guard is held. This value is consumed even on errors.
    pub fn send_once(self) -> Result<SendReport, LabError> {
        let original = self.owned.send_once()?;
        let raw = self.archives.read(&original.sha256).map_err(storage)?;
        check(raw.len() as u64 == original.bytes && sagrada_lab::sha256(&raw) == original.sha256)?;
        #[derive(Deserialize)]
        struct Reply {
            state: super::SendState,
        }
        let reply: Reply = serde_json::from_slice(&raw).map_err(storage)?;
        Ok(SendReport {
            state: reply.state,
            create_original_sha256: original.sha256,
        })
    }
}

pub struct Read {
    control: Controller,
    request: observer::Read,
}
pub struct Observation {
    control: Controller,
    original: observer::Observation,
}
impl Read {
    /// The bounded peer exchange can run on a blocking task outside the writer.
    pub fn receive(self) -> Result<Observation, LabError> {
        let original = self.request.receive(&self.control.peer)?;
        Ok(Observation {
            control: self.control,
            original,
        })
    }
}

impl Observation {
    pub fn retain(self, store: &mut Store) -> Result<ReadReport, LabError> {
        same_writer(&self.control.writer, store)?;
        let o = &self.original;
        check(
            o.generation() == self.control.ticket.generation
                && o.attempt_id() == self.control.ticket.attempt_id,
        )?;
        let request = lab_core::decode_record_json(o.query())?;
        #[derive(Deserialize)]
        struct Reply {
            schema: String,
            state: ObservationState,
            query_sha256: String,
        }
        let reply: Reply = serde_json::from_slice(o.reply()).map_err(storage)?;
        let query_sha256 = sagrada_lab::sha256(o.query());
        check(
            reply.schema == "catechism-calibration-observer-original/1"
                && reply.query_sha256 == query_sha256,
        )?;
        let phase_receipt = if reply
            .state
            .commits_phase(!request["expected_task_id"].is_null())
        {
            Some(store.record_calibration_phases(o)?)
        } else {
            // Persist the observed originals for supervised reconciliation.
            // A pending/ambiguous read cannot close an attempt or release funds.
            store.private_archives.put(o.query()).map_err(storage)?;
            store.private_archives.put(o.reply()).map_err(storage)?;
            None
        };
        Ok(ReadReport {
            state: reply.state,
            query_sha256,
            reply_sha256: sagrada_lab::sha256(o.reply()),
            phase_receipt,
        })
    }
}
