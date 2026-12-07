//! Reconstruct a root-enrolled observation from its exact private originals.
//! The original immutable receiver wrote a synced, exclusive directory entry
//! before opening its only SDK client. An unchanged directory on a continuously
//! held local filesystem supplies positive time evidence under the independently
//! reviewed host/clock assumptions; an empty lookup alone supplies none.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const INVENTORY: &str = "f164e799914dd7938cb17fc807d4479705c809fcaafab9735c60360b46ac2934";
const ROLES: [&str; 9] = [
    "authority",
    "frame_check",
    "initial_deployment",
    "lookup",
    "physical_journal",
    "review",
    "sender_render",
    "source_inventory",
    "stopped",
];
const ASSUMPTIONS: [&str; 5] = [
    "no_privileged_journal_rewrite",
    "continuous_original_disk_and_boot",
    "no_clock_rollback",
    "sole_enrolled_sender_path",
    "intent_fsynced_before_provider_client",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    schema: String,
    ticket_sha256: String,
    roles: BTreeMap<String, String>,
    independent: Review,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    schema: String,
    decision: String,
    ticket_sha256: String,
    frame_sha256: String,
    sender_inventory_sha256: String,
    sender_config_sha256: String,
    coordinator_elf_sha256: String,
    boot_id: String,
    journal_device: u64,
    journal_inode: u64,
    roles_sha256: BTreeMap<String, String>,
    assumptions: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Zero {
    schema: String,
    scope: String,
    reason: String,
    attributable_nano_usd: u64,
    attempt_id: String,
    proof_sha256: String,
    disposition_command_id: String,
    disposition_sequence: u64,
    disposition_head: String,
    independent_review_sha256: String,
    review_original: String,
}
fn raw(s: &str, max: usize) -> Result<Vec<u8>, LabError> {
    let b = STANDARD.decode(s).map_err(storage)?;
    check(!b.is_empty() && b.len() <= max && STANDARD.encode(&b) == s)?;
    Ok(b)
}
fn val(b: &[u8]) -> Result<Value, LabError> {
    serde_json::from_slice(b).map_err(storage)
}
fn n(v: &Value) -> Result<u64, LabError> {
    v.as_u64().ok_or_else(|| storage("missing custody number"))
}
fn st(v: &Value) -> Result<&str, LabError> {
    v.as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| storage("missing custody field"))
}
fn blob(archives: &ArchiveStore, pin: &str, max: usize) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(pin)?;
    let b = archives.read(pin).map_err(storage)?;
    check(!b.is_empty() && b.len() <= max && sagrada_lab::sha256(&b) == pin)?;
    Ok(b)
}

fn directory(
    v: &Value,
    device: u64,
    inode: u64,
    boot: &str,
    challenge_unix_ns: u64,
    deadline_mono_ns: u64,
) -> Result<(), LabError> {
    let creation = n(&v["ctime_ns"])?;
    let modified = n(&v["mtime_ns"])?;
    let observed = n(&v["clock_ns"])?;
    let mono = n(&v["monotonic_ns"])?;
    let operator_start = n(&v["operator_intent_unix_ns"])?;
    let prior = challenge_unix_ns.min(operator_start);
    // Bound this test away from the underlying filesystem timestamp tick.
    check(
        device > 0
            && inode > 0
            && v["dev"] == device
            && v["ino"] == inode
            && v["uid"] == 999
            && v["gid"] == 11001
            && v["mode"] == 0o700
            && v["boot_id"] == boot
            && n(&v["entries"])? == 0
            && v["both_directory_times_predate_operator_intent"] == true
            && creation > 0
            && modified > 0
            && prior.saturating_sub(creation) > 1_000_000_000
            && prior.saturating_sub(modified) > 1_000_000_000
            && observed > challenge_unix_ns
            && observed > operator_start
            && mono > deadline_mono_ns
            && deadline_mono_ns > 0,
    )
}

pub(super) struct Verified {
    pub ticket: lab_core::calibration_admission::Ticket,
    pub consume: Envelope,
    pub receipt: Receipt,
}
pub(super) fn verify(
    c: &Envelope,
    packet: &[u8],
    zero: Option<&[u8]>,
    r: &impl StateReader,
    generation: &str,
    db: &Connection,
    archives: &ArchiveStore,
    through: u64,
) -> Result<Verified, LabError> {
    let req = core::request(c)?;
    check(packet.len() <= 512 * 1024 && sagrada_lab::sha256(packet) == req.proof_sha256)?;
    let p: Proof = serde_json::from_slice(packet).map_err(storage)?;
    let w = &p.independent;
    lab_core::validate_digest(&p.ticket_sha256)?;
    check(
        p.schema == "calibration-pretransport-proof/1"
            && w.schema == "calibration-pretransport-independent-review/1"
            && w.decision == "confirmed_no_provider_contact"
            && w.ticket_sha256 == p.ticket_sha256
            && w.sender_inventory_sha256 == INVENTORY
            && w.assumptions.len() == ASSUMPTIONS.len()
            && w.assumptions
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>()
                == ASSUMPTIONS.into_iter().collect()
            && p.roles.keys().map(String::as_str).eq(ROLES)
            && w.roles_sha256.keys().map(String::as_str).eq(ROLES),
    )?;
    let mut orig = BTreeMap::new();
    for role in ROLES {
        let b = raw(&p.roles[role], 256 * 1024)?;
        check(sagrada_lab::sha256(&b) == w.roles_sha256[role])?;
        orig.insert(role, b);
    }
    let t = crate::calibration_admission::retained_ticket(archives, &p.ticket_sha256)?;
    check(t.attempt_id == req.attempt_id && t.generation == generation)?;
    let id = format!("calibration-{}-start", p.ticket_sha256);
    let (consume, receipt) =
        crate::sandbox::calibration_collection::committed(db, &id, generation, through)?;
    check(receipt.outcome["calibration_ticket_sha256"] == p.ticket_sha256)?;
    let marker = r
        .entity(&format!("calibration_ticket_use:{id}"))?
        .ok_or_else(|| storage("missing calibration consumption"))?;
    let source = val(&blob(archives, st(&marker.data["source_sha256"])?, 65536)?)?;
    let target = &source["target"];
    let cfg = st(&target["adapter_config"]["sha256"])?;
    let svc = val(&blob(archives, cfg, 65536)?)?;
    let win = val(&blob(archives, st(&source["window_sha256"])?, 65536)?)?;
    let ch = val(&blob(archives, st(&source["challenge_sha256"])?, 8192)?)?;
    let frozen = val(&orig["frame_check"])?;
    let rows = frozen["frame_records"]
        .as_array()
        .ok_or_else(|| storage("missing frozen calibration frame"))?;
    check(
        rows.len() == 1
            && rows[0]["command_id"] == id
            && rows[0]["sequence"] == receipt.sequence
            && rows[0]["frame_sha256"] == w.frame_sha256,
    )?;
    let bytes = blob(archives, &w.frame_sha256, 65536)?;
    let f = val(&bytes)?;
    let inner = val(&raw(st(&f["frame_base64"])?, 16384)?)?;
    let wire = blob(archives, st(&source["provider_wire_sha256"])?, 32768)?;
    let policy_hash =
        sagrada_lab::sha256(&lab_core::canonical_record_bytes(&f["policy_document"])?);
    check(
        inner["phase"] == "create"
            && inner["authority_generation"] == generation
            && inner["attempt_id"] == t.attempt_id
            && inner["worker_id"] == t.worker_id
            && inner["consumption_command_id"] == receipt.command_id
            && inner["consumption_sequence"] == receipt.sequence
            && inner["prepared_proto_sha256"] == source["provider_wire_sha256"]
            && inner["prepared_proto_base64"] == STANDARD.encode(&wire)
            && f["create"].is_null()
            && f["task"].is_null()
            && receipt.outcome["operating_policy_use"]["policy_sha256"] == policy_hash,
    )?;
    let deployed = val(&orig["initial_deployment"])?;
    let render = val(&orig["sender_render"])?;
    check(
        source["schema"] == "catechism-calibration-start-source/1"
            && win["boot_id"] == w.boot_id
            && ch["boot_id"] == w.boot_id
            && ch["head"] == source["tip"]["head"]
            && ch["window_sha256"] == source["window_sha256"]
            && source["tip"]["sequence"]
                .as_u64()
                .and_then(|v| v.checked_add(1))
                == Some(receipt.sequence)
            && win["exclusive_control_scope_sha256"] == w.roles_sha256["authority"]
            && w.roles_sha256["source_inventory"] == INVENTORY
            && render["runtime_inventory_sha256"] == INVENTORY
            && render["schema"] == "catechism-private-sender-render/1"
            && render["config_sha256"] == cfg
            && cfg == w.sender_config_sha256
            && t.digest()? == p.ticket_sha256
            && render["ticket_sha256"] == p.ticket_sha256
            && win["release_sha256"] == w.coordinator_elf_sha256
            && deployed["executable"]["sha256"] == w.coordinator_elf_sha256
            && svc["systemd"]["daemon"] == deployed
            && target["work_root"]["device"] == w.journal_device
            && target["work_root"]["inode"] == w.journal_inode
            && rows[0]["bytes"] == bytes.len()
            && f["schema"] == "catechism-calibration-sidecar-request/1"
            && f["consumption"] == json!({"command":consume,"receipt":receipt})
            && f["ticket"]["attempt_id"] == t.attempt_id
            && f["ticket"]["calibration_ticket_sha256"] == p.ticket_sha256
            && f["ticket"]["request_sha256"] == t.request_sha256,
    )?;
    check(
        val(&orig["stopped"])?
            == json!({"sender_pid":0,"writer_pid":0,"sender_state":"inactive","writer_state":"inactive","journal_entries":0})
            && val(&orig["lookup"])?
                == json!({"create_original_sha256":null,"state":"no_verified_original"}),
    )?;
    let issued = n(&ch["issued_unix_seconds"])?
        .checked_mul(1_000_000_000)
        .ok_or_else(|| storage("invalid challenge time"))?;
    directory(
        &val(&orig["physical_journal"])?,
        w.journal_device,
        w.journal_inode,
        &w.boot_id,
        issued,
        n(&inner["deadline_monotonic_ns"])?,
    )?;
    let review = val(&orig["review"])?;
    let (claim, claim_rc) = crate::sandbox::calibration_collection::committed(
        db,
        &format!("calibration-{}-claim", p.ticket_sha256),
        generation,
        through,
    )?;
    check(
        review["schema"] == "catechism-independent-pretransport-review/1"
            && review["role"] == "independent_review"
            && review["finding"] == "pretransport_proved"
            && review["modal_client_opened_for_attempt"] == false
            && review["modal_sandbox_create_entered"] == false
            && review["ticket_sha256"] == p.ticket_sha256
            && review["generation"] == generation
            && review["attempt_id"] == t.attempt_id
            && review["worker_id"] == t.worker_id
            && review["execution_id"] == t.execution_id
            && review["enrolled_create_frame"] == rows[0]
            && review["custody"] == val(&orig["physical_journal"])?
            && review["recovered_lookup"] == val(&orig["lookup"])?
            && review["source_witness_issued"] == ch["issued_unix_seconds"]
            && review["source"]["installed_inventory_sha256"] == INVENTORY
            && review["consumption"]
                == json!({"command_id":receipt.command_id,"sequence":receipt.sequence,"head":receipt.head,"request_hash":receipt.request_hash})
            && review["claim"]
                == json!({"command_id":claim.command_id,"sequence":claim_rc.sequence,"head":claim_rc.head})
            && claim_rc.sequence.checked_add(1) == Some(receipt.sequence),
    )?;
    if let Some(b) = zero {
        check(
            req.zero_charge_sha256.as_deref() == Some(sagrada_lab::sha256(b).as_str())
                && b.len() <= 128 * 1024,
        )?;
        let z: Zero = serde_json::from_slice(b).map_err(storage)?;
        let id = core::command_id(core::COMMAND, &t.attempt_id)?;
        let (disp, rc) =
            crate::sandbox::calibration_collection::committed(db, &id, generation, through)?;
        check(
            disp.command_type == core::COMMAND
                && disp.payload["proof_sha256"] == req.proof_sha256
                && z.schema == "calibration-zero-modal-charge/1"
                && z.scope == "this_modal_compute_attempt_only"
                && review["attributable_modal_charge_nano_usd"] == 0
                && z.reason == "provider_not_contacted"
                && z.attributable_nano_usd == 0
                && z.attempt_id == t.attempt_id
                && z.proof_sha256 == req.proof_sha256
                && z.disposition_command_id == rc.command_id
                && z.disposition_sequence == rc.sequence
                && z.disposition_head == rc.head
                && z.independent_review_sha256 == w.roles_sha256["review"]
                && sagrada_lab::sha256(&raw(&z.review_original, 65536)?)
                    == z.independent_review_sha256,
        )?;
    } else {
        check(req.zero_charge_sha256.is_none())?;
    }
    Ok(Verified {
        ticket: t,
        consume,
        receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn original() -> Value {
        json!({"dev":1,"ino":2,"uid":999,"gid":11001,"mode":448,"boot_id":"boot","entries":0,
        "clock_ns":5_000_000_000u64,"monotonic_ns":300,"ctime_ns":10,"mtime_ns":9,
        "operator_intent_unix_ns":3_000_000_000u64,"both_directory_times_predate_operator_intent":true})
    }
    #[test]
    fn different_or_missing_custody_cannot_clear_a_slot() {
        let v = original();
        let check = |v: &Value| directory(v, 1, 2, "boot", 3_000_000_000, 200);
        assert!(check(&v).is_ok());
        for (field, new) in [
            ("entries", json!(1)),
            ("ino", json!(3)),
            ("dev", json!(2)),
            ("boot_id", json!("replaced")),
            ("ctime_ns", json!(3_000_000_000u64)),
            ("mtime_ns", json!(4_000_000_000u64)),
            ("monotonic_ns", json!(190)),
            ("both_directory_times_predate_operator_intent", json!(false)),
        ] {
            let mut bad = v.clone();
            bad[field] = new;
            assert!(check(&bad).is_err(), "{field}");
        }
        let mut incomplete = v;
        incomplete.as_object_mut().unwrap().remove("ctime_ns");
        assert!(check(&incomplete).is_err());
    }
}
