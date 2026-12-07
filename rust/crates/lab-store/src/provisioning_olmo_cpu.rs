//! One CPU-only start of the previously acknowledged image, with its own held
//! reservation and a separately attributed, measured-worker setup prerequisite.
use super::*;
use lab_core::{olmo_image_cpu as cpu, olmo_import_archive as prior};
use serde_json::{json, Value};

const JOURNAL: &str = "/var/lib/research-lab-olmo-image-cpu";
const APP_ID: &str = "ap-pcH2icmrbpDyehSFPv7l41";
const PRIOR_RESULT: &str = "2a6e0ac95ea3a5ca46e1be0ab61c09841a11fc22276c2e8faf629818abc78153";
const PRIOR_RECEIPT: &str = "6f46b543d48d4a228a23e776c62ad95cd81672978a4cd28dfd61a696f4315efc";
const GUEST: &str = include_str!("../../../../src/research_lab/olmo_image_cpu_guest.py");
use lab_core::olmo::{PLAN, WORKER};
const ENTRY: &str = "f097c44f545770464af0b426bba823413b7529a0d45936f00ba60b02f75bb7ec";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Handoff {
    schema: String,
    consumption_command_id: String,
    consumption_sequence: u64,
    consumption_head: String,
    original_observation_id: String,
    prior_archive_observation_id: String,
    image_id: String,
    app_id: String,
    collector_sha256: String,
    challenge: String,
}
fn handoff(c: &crate::Receipt) -> Result<Handoff, LabError> {
    require(c.command_id == cpu::CONSUME_ID && c.sequence == 1382)?;
    lab_core::validate_digest(&c.head)?;
    let challenge = hash(&encode(&json!([
        "olmo-image-cpu-challenge/1",
        c.command_id,
        c.sequence,
        c.head,
        status::IMAGE,
        prior::OBSERVATION
    ]))?);
    Ok(Handoff {
        schema: "olmo-image-cpu-handoff/1".into(),
        consumption_command_id: c.command_id.clone(),
        consumption_sequence: c.sequence,
        consumption_head: c.head.clone(),
        original_observation_id: status::ORIGINAL.into(),
        prior_archive_observation_id: prior::OBSERVATION.into(),
        app_id: APP_ID.into(),
        image_id: status::IMAGE.into(),
        collector_sha256: cpu::collector_sha256(),
        challenge,
    })
}
fn retained_handoff(conn: &Connection) -> Result<Handoff, LabError> {
    handoff(&crate::read_receipt(conn, cpu::CONSUME_ID)?.ok_or_else(no)?)
}
fn original_anchors(
    r: &impl StateReader,
    arcs: &ArchiveStore,
    conn: &Connection,
) -> Result<Anchors, LabError> {
    let a = archive::original_anchors(r, arcs, conn)?;
    require(bytes(&a.image_request.bytes(PACKAGE)?, 4)? == APP_ID.as_bytes())?;
    let o = prior::current(r)?
        .and_then(|v| v.observation)
        .ok_or_else(no)?;
    let e = crate::read_receipt(conn, prior::OBSERVE_ID)?.ok_or_else(no)?;
    require(
        e.sequence == 1381
            && e.head == cpu::CLOSED_HEAD
            && o.outcome == core::Outcome::Uncertain
            && o.result_sha256 == PRIOR_RESULT
            && o.receipt.sha256 == PRIOR_RECEIPT
            && o.receipt.size_bytes == 261,
    )?;
    require(archive::checked(arcs, conn, &a, &o)? == 0)?;
    Ok(a)
}

#[path = "provisioning_olmo_cpu_wire.rs"]
mod wire;
use wire::classify;

fn checked(
    arcs: &ArchiveStore,
    conn: &Connection,
    a: &Anchors,
    o: &status::StatusObservation,
) -> Result<Option<Value>, LabError> {
    require(o.observation_id == cpu::OBSERVATION)?;
    let raw = reopen(arcs, &o.receipt, &o.result_sha256)?;
    let (outcome, proof) = classify(&raw, &retained_handoff(conn)?, &a.token)?;
    require(outcome == o.outcome)?;
    Ok(proof)
}
pub(crate) fn runnable_receipt(store: &Store) -> Result<Value, LabError> {
    let r = SqlReader(&store.connection);
    let o = cpu::current(&r)?
        .and_then(|v| v.observation)
        .ok_or_else(no)?;
    require(o.outcome == core::Outcome::Completed)?;
    let a = original_anchors(&r, &store.private_archives, &store.connection)?;
    let witness = checked(&store.private_archives, &store.connection, &a, &o)?.ok_or_else(no)?;
    Ok(
        json!({"observation_id":cpu::OBSERVATION,"image_id":status::IMAGE,"image_mutation_acknowledgements":1,
        "readiness_evidence":"verified_cpu_start_and_worker_hashes","original_import_outcome":"uncertain",
        "worker_witness":witness,"original_observation_id":status::ORIGINAL,"prior_archive_observation_id":prior::OBSERVATION,
        "cache_disposition":null,"cost_established_by_receipt":false}),
    )
}
pub(crate) fn replay(
    c: &Envelope,
    r: &impl StateReader,
    arcs: &ArchiveStore,
    conn: &Connection,
    writes: &[Entity],
) -> Result<Transition, LabError> {
    let a = original_anchors(r, arcs, conn)?;
    let evidence = if c.command_type == cpu::CONSUME {
        cpu::Evidence::Consume
    } else {
        let row = writes.iter().find(|w| w.key == cpu::KEY).ok_or_else(no)?;
        let d: cpu::Data = serde_json::from_value(row.data.clone()).map_err(storage)?;
        let o = d.observation.ok_or_else(no)?;
        let q: cpu::Observe = serde_json::from_value(c.payload.clone()).map_err(storage)?;
        require(o.result_sha256 == q.result_sha256)?;
        checked(arcs, conn, &a, &o)?;
        cpu::Evidence::Observe {
            outcome: o.outcome,
            receipt: o.receipt,
        }
    };
    cpu::transition(c, r, &evidence)
}
impl Store {
    pub fn supervised_olmo_image_cpu(&mut self, c: &Envelope) -> Result<Value, LabError> {
        lab_core::validate_envelope(c)?;
        cpu::validate(c)?;
        if let Some(receipt) = self.receipt(&c.command_id)? {
            require(receipt.request_hash == lab_core::request_hash(c)?)?;
            return Ok(json!({"receipt":receipt,"fresh_handoff":null}));
        }
        require(c.expected_head.as_ref() == Some(&self.info()?.head))?;
        let r = SqlReader(&self.connection);
        let a = original_anchors(&r, &self.private_archives, &self.connection)?;
        let evidence = if c.command_type == cpu::CONSUME {
            cpu::Evidence::Consume
        } else {
            let q: cpu::Observe = serde_json::from_value(c.payload.clone()).map_err(storage)?;
            let raw = capture_under(JOURNAL)?;
            require(hash(&raw) == q.result_sha256)?;
            let (outcome, _) = classify(&raw, &retained_handoff(&self.connection)?, &a.token)?;
            let receipt = original_ref(&raw)?;
            let e = cpu::Evidence::Observe {
                outcome,
                receipt: receipt.clone(),
            };
            cpu::transition(c, &r, &e)?;
            require(store_original(&raw, &self.private_archives)? == receipt)?;
            e
        };
        let (receipt, fresh) = self.commit_bound_model(
            c,
            None,
            None,
            Some(&ex::Evidence::OlmoImageCpu(evidence)),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )?;
        let fresh_handoff = if fresh && c.command_type == cpu::CONSUME {
            Some(handoff(&receipt)?)
        } else {
            None
        };
        Ok(json!({"receipt":receipt,"fresh_handoff":fresh_handoff}))
    }
}
