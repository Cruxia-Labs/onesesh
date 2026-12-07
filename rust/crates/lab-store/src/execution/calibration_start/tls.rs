//! Closed, attested TLS evidence for a chained calibration start. The root
//! issuer inspected the service cgroup and completed a credential-free probe
//! for this challenge. Reading its historical record never reopens egress.
use super::{bytes, private, yes};
use crate::replacement_fence_wire as fence;
use lab_artifacts::ArchiveStore;
use lab_core::{calibration_admission::Ticket, LabError};
use serde::{Deserialize, Serialize};

const AGE_NS: u64 = 30_000_000_000;
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Sender {
    pid: u32,
    ticks: u64,
    invocation_id: String,
    unit_sha256: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    schema: String,
    nonce: String,
    challenge_sha256: String,
    attempt_id: String,
    ticket_sha256: String,
    scope_sha256: String,
    selection_sha256: String,
    hostname: String,
    port: u16,
    boot_id: String,
    probe_monotonic_ns: u64,
    observed_monotonic_ns: u64,
    observed_unix: u64,
    deadline_unix: u64,
    sender: Sender,
}

fn parse(
    raw: &[u8],
    challenge: &[u8],
    attempt: &str,
    ticket: &str,
    decision: &str,
    sender_unit: &str,
) -> Result<Witness, LabError> {
    yes(raw.len() <= 4096)?;
    let w: Witness =
        serde_json::from_value(lab_core::decode_record_json(raw)?).map_err(super::storage)?;
    let c: fence::Challenge = fence::parsed(challenge, 4096)?;
    lab_core::validate_digest(&w.selection_sha256)?;
    lab_core::validate_digest(&w.nonce)?;
    lab_core::validate_digest(sender_unit)?;
    yes(raw == bytes(&w)?
        && w.schema == "catechism-calibration-tls-witness/1"
        && w.challenge_sha256 == sagrada_lab::sha256(challenge)
        && w.nonce == c.nonce()
        && w.ticket_sha256 == ticket
        && w.attempt_id == attempt
        && w.scope_sha256 == decision
        && w.hostname == "api.modal.com"
        && w.port == 443
        && w.boot_id == c.boot_id
        && w.observed_unix >= c.issued_unix_seconds
        && w.observed_unix < c.expires_unix_seconds
        && w.deadline_unix > w.observed_unix
        && w.probe_monotonic_ns > 0
        && w.observed_monotonic_ns
            .checked_sub(w.probe_monotonic_ns)
            .is_some_and(|v| v <= AGE_NS)
        && w.sender.pid > 1
        && w.sender.ticks > 0
        && w.sender.invocation_id.len() == 32
        && w.sender
            .invocation_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && w.sender.unit_sha256 == sender_unit)?;
    Ok(w)
}
fn unit(config: &[u8]) -> Result<String, LabError> {
    let v = lab_core::decode_record_json(config)?;
    v["systemd"]["sidecar"]["fragment"]["sha256"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| super::invalid("missing enrolled sender fragment"))
}
fn remaining(w: &Witness, monotonic: u64, wall: u64) -> Result<u64, LabError> {
    yes(wall >= w.observed_unix && wall < w.deadline_unix && monotonic >= w.observed_monotonic_ns)?;
    let age = monotonic
        .checked_sub(w.probe_monotonic_ns)
        .ok_or_else(|| super::invalid("inconsistent sender clock"))?;
    let allowance = AGE_NS
        .checked_sub(age)
        .filter(|v| *v > 0)
        .ok_or_else(|| super::invalid("credential-free sender TLS probe expired"))?;
    Ok(allowance.min((w.deadline_unix - wall).saturating_mul(1_000_000_000)))
}
pub(super) fn replay(
    archive: &ArchiveStore,
    pin: Option<&str>,
    decision: Option<&str>,
    challenge: &[u8],
    t: &Ticket,
    config: &[u8],
) -> Result<(), LabError> {
    match (pin, decision) {
        (None, None) => Ok(()),
        (Some(pin), Some(d)) => {
            let raw = private(archive, pin, 4096)?;
            parse(
                &raw,
                challenge,
                &t.attempt_id,
                &t.digest()?,
                d,
                &unit(config)?,
            )?;
            Ok(())
        }
        _ => Err(super::invalid(
            "transport witness differs from admitted recovery",
        )),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn capture(
    archive: &ArchiveStore,
    t: &Ticket,
    decision: &str,
    challenge: &[u8],
    peer: &crate::activation::calibration_target::CalibrationPeer,
) -> Result<(String, std::time::Instant, u64), LabError> {
    use std::path::Path;
    let c: fence::Challenge = fence::parsed(challenge, 4096)?;
    lab_core::validate_digest(c.nonce())?;
    let path = Path::new(crate::replacement_storage::cloud_fence::INBOX)
        .join(format!("tls-{}.json", c.nonce()));
    let (raw, _) = crate::root_observation::protected_mailbox_file(&path, 4096, 11001)?;
    let w = parse(
        &raw,
        challenge,
        &t.attempt_id,
        &t.digest()?,
        decision,
        &unit(&peer.service_original()?)?,
    )?;
    let (pid, invocation) = peer.checked_sender_invocation()?;
    yes(pid == w.sender.pid && invocation == w.sender.invocation_id)?;
    // Use the earlier instant so that time spent checking and archiving cannot
    // extend the freshness bound.
    let started = std::time::Instant::now();
    let duration = remaining(&w, crate::modal_sidecar::monotonic_ns()?, fence::utc()?)?;
    let expires = started + std::time::Duration::from_nanos(duration);
    let pin = archive.put(&raw).map_err(super::storage)?.sha256;
    yes(sagrada_lab::sha256(&raw) == pin)?;
    Ok((pin, expires, w.deadline_unix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn sender_tls_witness_is_bound_to_one_challenge_and_clock_interval() {
        let h = "a".repeat(64);
        let boot = "00000000-0000-0000-0000-000000000001";
        let c=bytes(&json!({"schema":"catechism-calibration-source-challenge/1","nonce":h,"action_sha256":h,"activation_sha256":h,
            "generation":"test","head":h,"window_sha256":h,"boot_id":boot,"release_sha256":h,"issued_unix_seconds":10,"expires_unix_seconds":40})).unwrap();
        let v = json!({"schema":"catechism-calibration-tls-witness/1","nonce":h,"challenge_sha256":sagrada_lab::sha256(&c),"attempt_id":"third",
            "ticket_sha256":h,"scope_sha256":h,"selection_sha256":h,"hostname":"api.modal.com","port":443,"boot_id":boot,
            "probe_monotonic_ns":10_000_000_000u64,"observed_monotonic_ns":15_000_000_000u64,"observed_unix":15,"deadline_unix":200,
            "sender":{"pid":31,"ticks":351,"unit_sha256":h,"invocation_id":"a".repeat(32)}});
        let parsed = |v: &serde_json::Value| parse(&bytes(v).unwrap(), &c, "third", &h, &h, &h);
        let w = parsed(&v).unwrap();
        assert_eq!(remaining(&w, 20_000_000_000, 20).unwrap(), 20_000_000_000);
        for (m, wall) in [
            (14_999_999_999, 15),
            (40_000_000_000, 35),
            (20_000_000_000, 14),
            (20_000_000_000, 200),
        ] {
            assert!(remaining(&w, m, wall).is_err());
        }
        for (name, value) in [
            ("boot_id", json!("previous")),
            ("ticket_sha256", json!("b".repeat(64))),
            ("scope_sha256", json!("b".repeat(64))),
            ("nonce", json!("b".repeat(64))),
            ("attempt_id", json!("previous")),
            ("port", json!(80)),
            ("hostname", json!("other.example")),
            ("challenge_sha256", json!("b".repeat(64))),
            ("observed_monotonic_ns", json!(50_000_000_000u64)),
            ("deadline_unix", json!(15)),
            ("observed_unix", json!(40)),
        ] {
            let mut modified = v.clone();
            modified[name] = value;
            assert!(parsed(&modified).is_err(), "{name}");
        }
    }
}
