//! Reopen a release-bound prepare/verify pair after its measured predecessor.
use super::*;
use lab_core::olmo_setup::{bound_workspace as bound, public_workspace, volume_markers};

pub(super) fn check_suffix(
    conn: &Connection,
    origin: &StoreInfo,
    tip: &StoreInfo,
    previous: &marker_observation::Releases,
    release: &bound::Release,
) -> Result<(), LabError> {
    release.validate()?;
    let start = release.predecessor_sequence;
    require(tip.sequence.checked_sub(start).is_some_and(|n| n <= 6),
            "outside the two enrolled workspace jobs")?;
    let anchor = StoreInfo {
        sequence: start, head: release.predecessor_head.clone(), ..tip.clone()
    };
    previous.check_suffix(conn, origin, &anchor)?;
    let receipt = read_receipt(conn, &release.predecessor_command_id)?
        .ok_or_else(|| storage("missing measured workspace predecessor"))?;
    require(receipt.sequence == start && receipt.head == anchor.head
            && receipt.request_hash == release.predecessor_request_sha256
            && receipt.outcome["terminal"]["measurement_status"] == "both_roles_observed"
            && receipt.outcome["terminal"]["original_sha256"] == release.predecessor_observation_sha256,
            "different workspace predecessor measurement")?;
    replay_jobs(conn, anchor, tip, release)
}

pub(crate) fn replay_jobs(conn: &Connection, anchor: StoreInfo, tip: &StoreInfo, release: &bound::Release) -> Result<(), LabError> {
    let mut active: Option<(String, String, bool)> = None;
    let mut completed = 0;
    let mut failed = false;
    let release_hash = release.sha256()?;
    corrected_storage::replay_suffix(conn, anchor, tip, |_, cmd, head| {
        bound::validate(cmd)?;
        let role = cmd.payload["role"].as_str().ok_or_else(|| storage("missing workspace role"))?;
        require(!failed && public_workspace::ROLES.get(completed) == Some(&role), "workspace jobs out of order")?;
        match cmd.command_type.as_str() {
            bound::CONSUME => {
                let q: bound::Consume = serde_json::from_value(cmd.payload.clone()).map_err(storage)?;
                require(active.is_none() && q.release == *release, "different or duplicate workspace ticket")?;
                active = Some((head.to_owned(), lab_core::request_hash(cmd)?, false));
            }
            bound::NOTE | bound::OBSERVE => {
                let (issued_head, issued_request, noted) = active.as_mut()
                    .ok_or_else(|| storage("workspace result without a ticket"))?;
                require(cmd.payload["consumption_command_id"] == bound::id(&release_hash, role, "consume")
                        && cmd.payload["consumption_request_sha256"].as_str() == Some(issued_request.as_str()),
                        "workspace result belongs to another ticket")?;
                if cmd.command_type == bound::NOTE {
                    require(!*noted, "workspace uncertainty recorded twice")?;
                    *noted = true;
                } else {
                    let q: volume_markers::Observation = serde_json::from_value(cmd.payload.clone()).map_err(storage)?;
                    let terminal = bound::bound_terminal(release, &q, issued_head)?;
                    require(read_receipt(conn, &cmd.command_id)?.is_some_and(|r| r.outcome["terminal"] == terminal),
                            "workspace result differs from the verified original")?;
                    failed = terminal["success"] != true;
                    completed += 1;
                    active = None;
                }
            }
            _ => return Err(storage("unexpected bound workspace event")),
        }
        Ok(())
    })
}
