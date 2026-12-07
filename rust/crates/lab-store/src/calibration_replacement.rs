//! A root-enrolled conditional replacement. The HTTP command supplies no proof,
//! successor ticket, clock, provider target, or new economic limit.
use super::{storage, Event, Receipt, Store};
use crate::activation::calibration_operating::funding;
use crate::calibration_admission::FundingReader;
use crate::calibration_episode::Preparation;
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{
    calibration_funding::FundingBasis, calibration_replacement as retry, Envelope, LabError,
    StateReader, Transition,
};
use std::{
    fs::File,
    sync::{Arc, Weak},
};

fn need(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Conflict(
            "private replacement preparation differs".into(),
        ))
    }
}
struct Originals {
    prep: Preparation,
    funds: FundingBasis,
    origin: String,
    specification: Vec<u8>,
    instrument: Vec<u8>,
    selector: Vec<u8>,
}
impl Originals {
    fn capture(
        reader: &impl StateReader,
        a: &ArtifactStore,
        p: &ArtifactStore,
        h: &ArchiveStore,
    ) -> Result<Self, LabError> {
        let (_, active) = lab_core::activation::require_active(reader)?
            .ok_or_else(|| storage("missing replacement activation"))?;
        let prep = funding::replacement_preparation(&active, p, h)?;
        let t = &prep.ticket;
        Ok(Self {
            funds: funding::retained(&active, p, h)?,
            origin: active.origin_sha256,
            specification: a.read(&t.specification_sha256).map_err(storage)?,
            instrument: a.read(&t.instrument_sha256).map_err(storage)?,
            selector: a.read(&t.request_sha256).map_err(storage)?,
            prep,
        })
    }
    fn apply(&self, c: &Envelope, r: &impl StateReader, at: u64) -> Result<Transition, LabError> {
        let (_, a) = lab_core::activation::require_active(r)?
            .ok_or_else(|| storage("missing live replacement activation"))?;
        need(
            a.origin_sha256 == self.origin && a.activation_id == self.prep.policy.activation_sha256,
        )?;
        let retry = self
            .prep
            .replacement
            .as_ref()
            .ok_or_else(|| storage("missing recovery authority"))?;
        let reader = FundingReader {
            reader: r,
            funding: &self.funds,
        };
        retry::decide(
            c,
            &reader,
            &retry.selection,
            &retry.original_ticket,
            &self.prep.ticket,
            &self.specification,
            &self.instrument,
            &self.selector,
            at,
        )
    }
}
pub(crate) struct Verified {
    writer: Weak<File>,
    originals: Originals,
    command: Envelope,
    generation: String,
}
impl Verified {
    pub(crate) fn check_store(&self, s: &Store) -> Result<(), LabError> {
        need(
            self.generation == s.info()?.generation
                && Weak::ptr_eq(&self.writer, &Arc::downgrade(&s._writer_lock)),
        )
    }
    pub(crate) fn transition(
        &self,
        c: &Envelope,
        r: &impl StateReader,
        generation: &str,
    ) -> Result<Transition, LabError> {
        need(self.command == *c && self.generation == generation)?;
        self.originals
            .apply(c, r, crate::replacement_fence_wire::utc()?)
    }
}
pub(crate) fn replay(
    event: &Event,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<Transition, LabError> {
    let original = Originals::capture(reader, artifacts, private, archives)?;
    let at = event.outcome["allocation_checked_at_unix_seconds"]
        .as_u64()
        .ok_or_else(|| storage("missing retained allocation check time"))?;
    original.apply(&event.command, reader, at)
}
impl Store {
    /// Only the selected full request is eligible; this remains true after a
    /// disconnect or a later change to an unrelated ledger head.
    pub fn apply_calibration_replacement(&mut self, c: &Envelope) -> Result<Receipt, LabError> {
        need(
            c.command_type == retry::COMMAND && &self.selected_calibration_command("submit")? == c,
        )?;
        self.admit_calibration_replacement()
    }

    /// Select the single active private recovery from its activation origin.
    /// A duplicate returns its prior receipt even if the allocation has expired.
    pub fn admit_calibration_replacement(&mut self) -> Result<Receipt, LabError> {
        let scope = self
            .calibration_scope()
            .ok_or_else(|| storage("missing calibration scope"))?;
        let prep = scope
            .preparation()
            .ok_or_else(|| storage("missing selected replacement"))?;
        let retry = prep
            .replacement
            .as_ref()
            .ok_or_else(|| storage("current selection is not a replacement"))?;
        let tip = self.info()?;
        let command = retry
            .selection
            .prepare(&retry.original_ticket, &prep.ticket, &tip.head)?;
        scope.check_authoritative_command(&command)?;
        if self.receipt(&command.command_id)?.is_some() {
            let (original, receipt) = crate::sandbox::calibration_collection::committed(
                &self.connection,
                &command.command_id,
                &tip.generation,
                tip.sequence,
            )?;
            let h = original
                .expected_head
                .as_deref()
                .ok_or_else(|| storage("missing original replacement boundary"))?;
            need(
                original
                    == retry
                        .selection
                        .prepare(&retry.original_ticket, &prep.ticket, h)?,
            )?;
            return Ok(receipt);
        }
        let originals = Originals::capture(
            &crate::SqlReader(&self.connection),
            &self.artifacts,
            &self.private_artifacts,
            &self.private_archives,
        )?;
        need(
            lab_core::canonical_record_bytes(&serde_json::to_value(prep).map_err(storage)?)?
                == lab_core::canonical_record_bytes(
                    &serde_json::to_value(&originals.prep).map_err(storage)?,
                )?,
        )?;
        let v = Verified {
            writer: Arc::downgrade(&self._writer_lock),
            generation: tip.generation,
            originals,
            command,
        };
        self.commit_bound_all_with_administrative(
            &v.command,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(crate::StorageCommitEvidence::CalibrationReplacement(&v)),
            None,
        )
        .map(|x| x.0)
    }
}
