//! The private service and the scientific selection are independently pinned.
//! Only the Linux acquisition path can turn these document checks into a live proof.
#[cfg(test)]
use super::parse;
use super::{hash, invalid, need, record};
use lab_core::{calibration_admission::Ticket, LabError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};

const SOCKET: &str = "/run/research-lab-catechism-calibration/sender.sock";
const MODULE: &str = "research_lab.catechism_calibration_service";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BusParents {
    run: Value,
    directory: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Service {
    schema: String,
    socket_path: PathBuf,
    journal_path: PathBuf,
    systemd: Value,
    #[serde(default)]
    coordinator_bus_parents: Option<BusParents>,
    selection: Value,
    specification: Value,
    instrument: Value,
    request: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema: String,
    ticket: Value,
    expected_workspace_id: String,
    expected_workspace_name: String,
    expected_client_reference_sha256: String,
    rpc_sources: std::collections::BTreeMap<String, String>,
    policy_id: String,
    policy_intent_sha256: String,
    policy_version: u64,
    journal_device: u64,
    journal_inode: u64,
    #[serde(default)]
    replacement: Option<Replacement>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replacement {
    selection: lab_core::calibration_replacement::Selection,
    original_ticket: Ticket,
}

struct Checked {
    service: Service,
    lower: Selection,
    selection_sha256: String,
}

fn absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.as_os_str().len() <= 4096
        && path
            .components()
            .skip(1)
            .all(|part| matches!(part, Component::Normal(_)))
        && path.to_str().is_some_and(|s| {
            let p = path.components().collect::<PathBuf>();
            p.as_os_str() == path.as_os_str() && !s.contains('\0')
        })
}

fn check_service(
    raw: &[u8],
    pin: &str,
    t: &Ticket,
    policy_sha: &str,
    wire: &[u8],
) -> Result<Checked, LabError> {
    need(
        raw.len() <= 64 * 1024 && hash(raw) == pin,
        "calibration service pin differs",
    )?;
    let value = lab_core::decode_record_json(raw)?;
    need(
        lab_core::canonical_record_bytes(&value)? == raw,
        "noncanonical service configuration",
    )?;
    let service: Service = serde_json::from_value(value).map_err(crate::storage)?;
    let lower: Selection =
        serde_json::from_value(service.selection.clone()).map_err(crate::storage)?;
    let ticket_pin = t.digest()?;
    need(
        ((service.schema == "catechism-calibration-sender-service/1"
            && service.coordinator_bus_parents.is_none())
            || (service.schema == "catechism-calibration-sender-service/2"
                && service.coordinator_bus_parents.is_some()))
            && service.socket_path == Path::new(SOCKET)
            && absolute(&service.journal_path)
            && service
                .journal_path
                .starts_with("/srv/research-lab-private")
            && service.journal_path != Path::new("/srv/research-lab-private")
            && ((lower.schema == "catechism-calibration-create-sender-selection/2"
                    && service.selection.get("replacement").is_none())
                || (lower.schema == "catechism-calibration-create-sender-selection/3"
                    && lower.replacement.is_some()))
            && lower.ticket
                == json!({
                    "authority_generation":t.generation,"execution_id":t.execution_id,"attempt_id":t.attempt_id,
                    "worker_id":t.worker_id,"consumption_command_id":format!("calibration-{ticket_pin}-start"),
                    "calibration_ticket_sha256":ticket_pin,"specification_sha256":t.specification_sha256,
                    "instrument_sha256":t.instrument_sha256,"request_sha256":t.request_sha256
                })
            && lower.policy_id == t.policy_id
            && lower.policy_version == t.policy_pointer_version
            && lower.policy_intent_sha256 == policy_sha
            && lower.journal_device > 0
            && lower.journal_inode > 0,
        "calibration sender selection or policy differs",
    )?;
    lab_core::validate_digest(policy_sha)?;
    lab_core::validate_digest(&lower.expected_client_reference_sha256)?;
    let provider_id = |s: &str| {
        (1..=120).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    need(
        provider_id(&lower.expected_workspace_name) && provider_id(&lower.expected_workspace_id),
        "calibration workspace identifier differs",
    )?;
    need(
        lower.expected_workspace_id.starts_with("ac-") && lower.expected_workspace_id.len() > 3,
        "calibration workspace ID differs",
    )?;
    let rpc_files = [
        "modal_rpc.py",
        "rust_modal_sandbox_rpc_v1.py",
        "rust_modal_sandbox_sidecar_v1.py",
        "rust_modal_sidecar_v1.py",
    ];
    need(
        lower.rpc_sources.len() == rpc_files.len()
            && rpc_files.iter().all(|name| {
                lower
                    .rpc_sources
                    .get(*name)
                    .is_some_and(|d| lab_core::validate_digest(d).is_ok())
            }),
        "calibration sender RPC source inventory differs",
    )?;
    let specification = record(&service.specification)?;
    let instrument = record(&service.instrument)?;
    let request = record(&service.request)?;
    if let Some(replacement) = &lower.replacement {
        replacement.selection.verify_inputs(&replacement.original_ticket, t, &specification, &instrument, &request)?;
    } else {
        lab_core::catechism_calibration::verify_ticket_inputs(t, &specification, &instrument, &request)?;
    }
    need(
        !wire.is_empty() && service.instrument["sandbox_create_sha256"] == hash(wire),
        "calibration sender provider bytes differ",
    )?;
    let lower_bytes = record(&service.selection)?;
    need(
        lower_bytes.len() <= 32768,
        "calibration lower configuration exceeds receiver limit",
    )?;
    let selection_sha256 = hash(&lower_bytes);
    let sidecar = &service.systemd["sidecar"];
    let exe = sidecar["executable"]["path"]
        .as_str()
        .ok_or_else(|| invalid("calibration sender executable absent"))?;
    need(
        absolute(Path::new(exe))
            && sidecar["argv"]
                == json!([exe, "-I", "-B", "-m", MODULE, "3", "4", selection_sha256]),
        "calibration sender argv differs",
    )?;
    Ok(Checked {
        service,
        lower,
        selection_sha256,
    })
}

impl Service {
    /// Mount namespace roots can differ. Only the enclosing directories are
    /// local to each view; both readers must reach the same real bus socket and peer.
    fn coordinator_systemd(&self) -> Value {
        let mut selected = self.systemd.clone();
        if let Some(dirs) = &self.coordinator_bus_parents {
            selected["bus"]["run"] = dirs.run.clone();
            selected["bus"]["directory"] = dirs.directory.clone();
        }
        selected
    }
}

pub(crate) fn verify_retained_target(
    target: &super::TargetEnrollment,
    raw: &[u8],
    ticket: &Ticket,
    policy: &str,
    wire: &[u8],
) -> Result<String, LabError> {
    let v = check_service(raw, &target.adapter_config.sha256, ticket, policy, wire)?;
    need(
        v.service.journal_path == target.work_root.path
            && v.lower.journal_device == target.work_root.device
            && v.lower.journal_inode == target.work_root.inode,
        "retained sender journal differs",
    )?;
    Ok(v.selection_sha256)
}

#[cfg(target_os = "linux")]
mod live;
#[cfg(target_os = "linux")]
pub(crate) use live::{CalibrationInspection, CalibrationPeer, CalibrationSourceChallenge, CalibrationStart};

#[cfg(test)]
mod tests;
