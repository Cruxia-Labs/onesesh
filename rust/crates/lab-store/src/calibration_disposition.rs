//! Local administrator-only recovery. Original observations live in the private
//! archive for replay. No network, provider SDK, new start permit or result.
use crate::{storage, Event, Receipt, Store};
use lab_artifacts::ArchiveStore;
use lab_core::{calibration_disposition as core, Envelope, LabError, StateReader, Transition};
use rusqlite::Connection;
use serde_json::json;
use std::{
    fs::File,
    sync::{Arc, Weak},
};

mod forensics;
mod expiry;
fn check(v: bool) -> Result<(), LabError> {
    if v {
        Ok(())
    } else {
        Err(LabError::Conflict(
            "insufficient independent pre-provider evidence".into(),
        ))
    }
}

pub(crate) struct VerifiedCommand {
    writer: Weak<File>,
    evidence: forensics::Verified,
    command: Envelope,
    generation: String,
}
impl VerifiedCommand {
    pub(crate) fn check_store(&self, s: &Store) -> Result<(), LabError> {
        check(
            Weak::ptr_eq(&self.writer, &Arc::downgrade(&s._writer_lock))
                && self.generation == s.info()?.generation,
        )
    }
    pub(crate) fn transition(
        &self,
        c: &Envelope,
        r: &impl StateReader,
        generation: &str,
    ) -> Result<Transition, LabError> {
        check(&self.command == c && generation == self.generation)?;
        apply(c, r, &self.evidence)
    }
}
fn apply(
    c: &Envelope,
    r: &impl StateReader,
    v: &forensics::Verified,
) -> Result<Transition, LabError> {
    core::decide(
        c,
        r,
        &v.ticket,
        &v.consume,
        v.receipt.sequence,
        &v.receipt.head,
    )
}
fn verify(
    command: &Envelope, proof: &[u8], zero: Option<&[u8]>, rows: &impl StateReader, generation: &str,
    db: &Connection, archives: &ArchiveStore, through: u64,
) -> Result<forensics::Verified, LabError> {
    if core::is_precreate(&command.command_type) {
        expiry::verify(command, proof, zero, rows, generation, db, archives, through)
    } else { forensics::verify(command, proof, zero, rows, generation, db, archives, through) }
}

pub(crate) fn replay(
    e: &Event,
    r: &impl StateReader,
    db: &Connection,
    archives: &ArchiveStore,
) -> Result<Transition, LabError> {
    let p = core::request(&e.command)?;
    let proof = archives.read(&p.proof_sha256).map_err(storage)?;
    let zero = p
        .zero_charge_sha256
        .as_ref()
        .map(|z| archives.read(z).map_err(storage))
        .transpose()?;
    let v = verify(
        &e.command,
        &proof,
        zero.as_deref(),
        r,
        &e.generation,
        db,
        archives,
        e.sequence
            .checked_sub(1)
            .ok_or_else(|| storage("invalid CPU disposition sequence"))?,
    )?;
    apply(&e.command, r, &v)
}

impl Store {
    /// Select only the installed investigation and its original or replacement attempt. The
    /// root-protected directories enroll evidence out of band. Repeated calls
    /// return their original receipt even after later state advances.
    #[cfg(target_os = "linux")]
    pub fn dispose_calibration_pretransport(
        &mut self,
        proof_sha256: &str,
        zero_charge_sha256: Option<&str>,
    ) -> Result<Receipt, LabError> {
        use std::path::Path;
        let selected = self
            .calibration_scope()
            .and_then(|v| v.preparation())
            .ok_or_else(|| storage("missing closed CPU selection"))?;
        let t = &selected.ticket;
        lab_core::validate_digest(proof_sha256)?;
        let scope = self.calibration_scope().ok_or_else(|| storage("missing calibration scope"))?;
        check(scope.disposition_proof(&t.investigation_id, &t.attempt_id)==Some(proof_sha256))?;
        let [disposition,settle] = core::command_types(selected.replacement.is_some());
        let kind = if let Some(z) = zero_charge_sha256 {
            lab_core::validate_digest(z)?;
            settle
        } else { disposition };
        let id = core::command_id(kind, &t.attempt_id)?;
        let tip = self.info()?;
        let p = core::Request {
            attempt_id: t.attempt_id.clone(),
            proof_sha256: proof_sha256.into(),
            zero_charge_sha256: zero_charge_sha256.map(str::to_owned),
        };
        let payload = serde_json::to_value(p).map_err(storage)?;
        if self.receipt(&id)?.is_some() {
            let (original, retained) = crate::sandbox::calibration_collection::committed(
                &self.connection,
                &id,
                &tip.generation,
                tip.sequence,
            )?;
            check(original.command_type == kind && original.payload == payload)?;
            return Ok(retained);
        }
        let start = format!("calibration-{}-start", t.digest()?);
        let mut keys = vec![
            format!("execution:{}", t.execution_id),
            format!("attempt:{}", t.attempt_id),
            format!("budget:{}", t.budget_id),
            format!("calibration_ticket_use:{start}"),
            format!("{}:{}", core::KIND, t.attempt_id),
            "lab:control".into(),
        ];
        if kind == disposition {
            keys.extend([
                format!("worker:{}", t.worker_id),
                "resource_capacity:cpu".into(),
            ]);
        }
        let mut preconditions = std::collections::BTreeMap::new();
        for k in keys {
            let v = self.entity(&k)?.map_or(0, |e| e.version);
            preconditions.insert(k, v);
        }
        let command = Envelope {
            schema_version: 2,
            command_id: id,
            command_type: kind.into(),
            expected_head: Some(tip.head.clone()),
            preconditions,
            payload,
        };
        let read = |root: &str, pin: &str, max| {
            crate::root_observation::protected_config(
                &Path::new(root).join(format!("{pin}.json")),
                max,
            )
            .map(|v| v.0)
        };
        let b = read(
            "/etc/research-lab/calibration-disposition",
            proof_sha256,
            512 * 1024,
        )?;
        let z = zero_charge_sha256
            .map(|pin| read("/etc/research-lab/calibration-zero-charge", pin, 128 * 1024))
            .transpose()?;
        let v = verify(
            &command,
            &b,
            z.as_deref(),
            &crate::SqlReader(&self.connection),
            &tip.generation,
            &self.connection,
            &self.private_archives,
            tip.sequence,
        )?;
        check(v.ticket.digest()? == t.digest()?)?;
        check(self.private_archives.put(&b).map_err(storage)?.sha256 == proof_sha256)?;
        if let Some(z) = z {
            check(
                Some(
                    self.private_archives
                        .put(&z)
                        .map_err(storage)?
                        .sha256
                        .as_str(),
                ) == zero_charge_sha256,
            )?;
        }
        let verified = VerifiedCommand {
            writer: Arc::downgrade(&self._writer_lock),
            evidence: v,
            command,
            generation: tip.generation,
        };
        self.commit_bound_all_with_administrative(
            &verified.command,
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
            Some(crate::StorageCommitEvidence::CalibrationDisposition(
                &verified,
            )),
            None,
        )
        .map(|v| v.0)
    }
}
