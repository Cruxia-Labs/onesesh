//! A ticket is selected by an authenticated private startup independently of the
//! command and archived before admission. There is no wire command to select it.
//! A retained receipt never issues another permit. Replay verifies the original
//! selected ticket and the exact ordinary transition, including its use marker.
use crate::{storage, Store};
use lab_artifacts::ArchiveStore;
use lab_core::{
    calibration_admission::{Stage, Ticket},
    execution::{self, Evidence, Inputs},
    Entity, Envelope, LabError, StateReader, Transition,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: String,
    ticket: Ticket,
}

pub(crate) struct SelectedTicket {
    funding: Option<lab_core::calibration_funding::FundingBasis>,
    pin: String,
    ticket: Ticket,
}

impl SelectedTicket {
    fn from_private_archive(pin: &str, archives: &ArchiveStore) -> Result<Self, LabError> {
        lab_core::validate_digest(pin)?;
        let raw = archives.read(pin).map_err(storage)?;
        let value = lab_core::decode_record_json(&raw)?;
        if lab_core::canonical_bytes(&value)? != raw {
            return Err(LabError::Invalid("noncanonical CPU ticket".into()));
        }
        let d: Document = serde_json::from_value(value).map_err(storage)?;
        if d.schema != "supervised-cpu-calibration-ticket/1" || d.ticket.digest()? != pin {
            return Err(LabError::Invalid("private CPU selection differs".into()));
        }
        Ok(Self {
            funding: None,
            pin: pin.into(),
            ticket: d.ticket,
        })
    }

    pub(crate) fn names_job(&self, cmd: &Envelope) -> bool {
        Stage::from_command(cmd).is_ok()
            && (cmd
                .command_id
                .starts_with(&format!("calibration-{}-", self.pin))
                || cmd.payload["execution_id"] == self.ticket.execution_id
                || cmd.payload["attempt_id"] == self.ticket.attempt_id
                || cmd.payload["scope_id"] == self.ticket.scope_id)
    }
}

pub(crate) fn retained_ticket(archives: &ArchiveStore, pin: &str) -> Result<Ticket, LabError> {
    Ok(SelectedTicket::from_private_archive(pin, archives)?.ticket)
}

impl Store {
    /// Reopen the original, canonical ticket for readback without activating it.
    pub(crate) fn archived_calibration_ticket(&self, pin: &str) -> Result<Ticket, LabError> {
        retained_ticket(&self.private_archives, pin)
    }

    /// The private successor supplies an independently verified release-bound
    /// digest. An archive file's existence alone cannot activate the selection.
    pub(crate) fn bind_private_calibration_ticket(&mut self, pin: &str) -> Result<(), LabError> {
        if self.post_campaign_episode.is_some() || self.calibration_ticket.is_some() {
            return Err(LabError::Conflict("different or closed CPU owner".into()));
        }
        let mut t = SelectedTicket::from_private_archive(pin, &self.private_archives)?;
        if self.calibration_scope().is_some() {
            let (_, active) = lab_core::activation::require_active(&crate::SqlReader(&self.connection))?
                .ok_or_else(|| storage("missing active calibration"))?;
            let basis = crate::activation::calibration_operating::funding::retained(&active, &self.private_artifacts, &self.private_archives)?;
            if basis.ticket_digest() != pin { return Err(storage("funding and private startup selected different tickets")); }
            t.funding = Some(basis);
        }
        if self.info()?.generation != t.ticket.generation {
            return Err(LabError::Conflict(
                "different calibration generation".into(),
            ));
        }
        let spec = self
            .artifacts
            .read(&t.ticket.specification_sha256)
            .map_err(storage)?;
        let instrument = self
            .artifacts
            .read(&t.ticket.instrument_sha256)
            .map_err(storage)?;
        let request = self
            .artifacts
            .read(&t.ticket.request_sha256)
            .map_err(storage)?;
        if let Some(v)=self.calibration_scope().and_then(|s|s.preparation()).and_then(|p|p.replacement.as_ref()){
            v.selection.verify_inputs(&v.original_ticket,&t.ticket,&spec,&instrument,&request)?;
        } else {
            lab_core::catechism_calibration::verify_ticket_inputs(&t.ticket,&spec,&instrument,&request)?;
        }
        self.calibration_ticket = Some(t);
        Ok(())
    }

    /// Read-only guard for the one-shot sender of the selected startup. A
    /// receipt read, including after restart, never creates a dispatch ticket.
    pub(crate) fn recheck_private_calibration_start(
        &self,
        consumed: &Envelope,
    ) -> Result<(), LabError> {
        let selected = self
            .calibration_ticket
            .as_ref()
            .ok_or_else(|| LabError::Conflict("private CPU ticket is not selected".into()))?;
        let receipt = self
            .receipt(&consumed.command_id)?
            .ok_or_else(|| LabError::Conflict("CPU start has no committed receipt".into()))?;
        if receipt.request_hash != lab_core::request_hash(consumed)?
            || receipt.outcome["calibration_ticket_sha256"] != selected.pin
        {
            return Err(LabError::Conflict(
                "CPU start receipt does not match selected ticket".into(),
            ));
        }
        execution::recheck_calibration_start(
            &crate::SqlReader(&self.connection),
            consumed,
            &selected.ticket,
            &selected.pin,
            &self.info()?.generation,
        )
    }
}

pub(crate) struct FundingReader<'a, R> {
    pub(crate) reader: &'a R,
    pub(crate) funding: &'a lab_core::calibration_funding::FundingBasis,
}
impl<R:StateReader> StateReader for FundingReader<'_, R> {
    fn calibration_funding(&self)->Option<&lab_core::calibration_funding::FundingBasis>{Some(self.funding)}
    fn entity(&self,key:&str)->Result<Option<Entity>,LabError>{self.reader.entity(key)}
    fn require_live_execution_source(&self,pin:&str,resource:execution::ResourceClass)->Result<(),LabError>{
        self.reader.require_live_execution_source(pin,resource)
    }
    fn last_write_precedes(&self,earlier:&str,later:&str)->Result<bool,LabError>{self.reader.last_write_precedes(earlier,later)}
    fn entity_source_head(&self,key:&str,verb:&str)->Result<Option<String>,LabError>{
        self.reader.entity_source_head(key,verb)
    }
}
/// Only wrap the selected paid path. All other operations retain the original
/// reader (including historical release-specific operating profiles).
pub(crate) fn funded<'a,R:StateReader>(reader:&'a R, selected:Option<&'a SelectedTicket>,cmd:&Envelope)
    ->Option<FundingReader<'a,R>>{
    selected.and_then(|s|s.funding.as_ref()).filter(|f|f.names(cmd)).map(|funding| FundingReader{reader,funding})
}

pub(crate) fn capture_live(
    cmd: &Envelope,
    reader: &impl StateReader,
    generation: &str,
    selected: Option<&SelectedTicket>,
) -> Result<Inputs, LabError> {
    if let Some(r) = funded(reader, selected, cmd) {
        return capture_live_with_reader(cmd, &r, generation, selected);
    }
    capture_live_with_reader(cmd, reader, generation, selected)
}
fn capture_live_with_reader(
    cmd: &Envelope,
    reader: &impl StateReader,
    generation: &str,
    selected: Option<&SelectedTicket>,
) -> Result<Inputs, LabError> {
    if let Some(s) = selected.filter(|s| s.names_job(cmd)) {
        return execution::capture_calibration(cmd, reader, generation, &s.ticket, &s.pin);
    }
    execution::capture(cmd, reader)
}

pub(crate) fn decide(
    cmd: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
    generation: &str,
    selected: Option<&SelectedTicket>,
) -> Result<Transition, LabError> {
    if let Some(r) = funded(reader, selected, cmd) {
        return decide_with_reader(cmd, &r, evidence, generation, selected);
    }
    decide_with_reader(cmd, reader, evidence, generation, selected)
}
fn decide_with_reader(
    cmd: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
    generation: &str,
    selected: Option<&SelectedTicket>,
) -> Result<Transition, LabError> {
    if let Some(s) = selected.filter(|s| s.names_job(cmd)) {
        return execution::decide_calibration(cmd, reader, evidence, generation, &s.ticket, &s.pin);
    }
    execution::decide(cmd, reader, evidence)
}

pub(crate) fn replay_ticket(
    cmd: &Envelope,
    writes: &[Entity],
    archives: &ArchiveStore,
) -> Result<Option<SelectedTicket>, LabError> {
    let mut markers = writes.iter().filter(|r| r.kind == "calibration_ticket_use");
    let Some(marker) = markers.next() else {
        return Ok(None);
    };
    let digest = marker.data["ticket_sha256"]
        .as_str()
        .ok_or_else(|| storage("missing CPU ticket pin"))?;
    let selected = SelectedTicket::from_private_archive(digest, archives)?;
    if markers.next().is_some()
        || marker.key != format!("calibration_ticket_use:{}", cmd.command_id)
        || marker.version != 1
        || marker.data["request_hash"] != lab_core::request_hash(cmd)?
        || marker.data["attempt_id"] != selected.ticket.attempt_id
        || !selected.names_job(cmd)
    {
        return Err(storage("historical calibration ticket use differs"));
    }
    Ok(Some(selected))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SPEC: &[u8] =
        include_bytes!("../../lab-core/tests/fixtures/calibration_cpu/specification.json");
    const TOOL: &[u8] =
        include_bytes!("../../lab-core/tests/fixtures/calibration_cpu/instrument.json");
    const REQUEST: &[u8] =
        include_bytes!("../../lab-core/tests/fixtures/calibration_cpu/request.json");

    fn ticket(store: &Store) -> Ticket {
        let ids = lab_core::decode_record_json(REQUEST).unwrap();
        Ticket {
            decision_sha256: "1".repeat(64),
            generation: "calibration-test".into(),
            investigation_id: "research".into(),
            plan_sha256: "a".repeat(64),
            budget_id: "alpha".into(),
            scope_id: "scope".into(),
            execution_id: ids["execution_id"].as_str().unwrap().into(),
            attempt_id: ids["attempt_id"].as_str().unwrap().into(),
            worker_id: "sensor".into(),
            specification_sha256: store.artifacts.put(SPEC).unwrap().sha256,
            instrument_sha256: store.artifacts.put(TOOL).unwrap().sha256,
            request_sha256: store.artifacts.put(REQUEST).unwrap().sha256,
            reservation_nano_usd: lab_core::catechism_calibration::RESERVATION,
            unprovisioned_nano_usd: 2_290_771_426,
            prior_native_attempt: "old-cpu".into(),
            native_version_before_claim: 74,
            budget_version_before_submit: 175,
            imported_cpu_sha256: "b".repeat(64),
            policy_id: "accepted-policy".into(),
            policy_pointer_version: 51,
        }
    }

    fn archive(store: &Store, t: &Ticket) -> String {
        let b = lab_core::canonical_bytes(
            &json!({"schema":"supervised-cpu-calibration-ticket/1","ticket":t}),
        )
        .unwrap();
        let sha = store.private_archives.put(&b).unwrap().sha256;
        assert_eq!(sha, t.digest().unwrap());
        sha
    }

    #[test]
    fn archived_selection_and_verified_history_do_not_activate_a_reopened_store() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("lab.db");
        let mut s = Store::create(&path, "calibration-test").unwrap();
        let t = ticket(&s);
        let pin = archive(&s, &t);
        let consume = t.prepare(Stage::ConsumeStart, Default::default()).unwrap();
        let mut forged = t.clone();
        forged.specification_sha256 = s.artifacts.put(b"{}").unwrap().sha256;
        let forged_pin = archive(&s, &forged);
        assert!(s.bind_private_calibration_ticket(&forged_pin).is_err());
        assert!(s.calibration_ticket.is_none());
        s.bind_private_calibration_ticket(&pin).unwrap();
        assert!(s.bind_private_calibration_ticket(&pin).is_err());
        assert!(s.recheck_private_calibration_start(&consume).is_err());
        let marker = Entity {
            key: format!("calibration_ticket_use:{}", consume.command_id),
            kind: "calibration_ticket_use".into(),
            version: 1,
            data: json!({"ticket_sha256":pin,"request_hash":lab_core::request_hash(&consume).unwrap(),"attempt_id":t.attempt_id}),
        };
        drop(s);
        let s = Store::open(&path, "calibration-test").unwrap();
        assert!(s.calibration_ticket.is_none());
        // A prospective marker demonstrates the archival proof parser alone.
        // No consumption or remote authority exists in this disposable store.
        // Exercise the same projection that must accept the marker on commit
        // and reopen, without writing a synthetic receipt into this Store.
        let projection = rusqlite::Connection::open_in_memory().unwrap();
        crate::project(&projection, &marker, 1).unwrap();
        let candidates = std::slice::from_ref(&marker);
        assert!(replay_ticket(&consume, candidates, &s.private_archives)
            .unwrap()
            .is_some());
        let mut wrong = marker.clone();
        wrong.data["attempt_id"] = json!("different");
        assert!(replay_ticket(&consume, &[wrong], &s.private_archives).is_err());
        assert!(replay_ticket(&consume, &[marker.clone(), marker], &s.private_archives).is_err());
        assert!(s.recheck_private_calibration_start(&consume).is_err());
        assert!(
            s.calibration_ticket.is_none() && s.receipt(&consume.command_id).unwrap().is_none()
        );
    }
}
