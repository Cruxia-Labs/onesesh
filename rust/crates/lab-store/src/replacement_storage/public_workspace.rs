//! A stopped 003 clone can reopen only along the two enrolled workspace operations.
use super::*;
use lab_core::olmo_setup::{
    paired_volume as paired, public_workspace as workspace, volume_markers,
};
pub(super) fn check_suffix(
    conn: &Connection,
    origin: &StoreInfo,
    tip: &StoreInfo,
    markers: &volume_markers::Release,
    pair: &paired::Release,
    r: &workspace::Release,
) -> Result<(), LabError> {
    require(
        (1418..=1424).contains(&tip.sequence),
        "unexpected workspace checkpoint",
    )?;
    let anchor = StoreInfo {
        sequence: 1418,
        head: workspace::ORIGIN.into(),
        ..tip.clone()
    };
    paired_volume::check_suffix(conn, origin, &anchor, markers, pair)?;
    require(
        read_receipt(conn, paired::OBSERVE_ID)?.is_some_and(|q| {
            q.head == workspace::ORIGIN
                && q.sequence == 1418
                && q.request_hash == workspace::ORIGIN_REQUEST
        }),
        "paired volume observation changed",
    )?;
    let mut active = None;
    let mut completed = 0usize;
    let mut stopped = false;
    corrected_storage::replay_suffix(conn, anchor, tip, |_, c, head| {
        workspace::validate(c)?;
        let role = c.payload["role"].as_str().unwrap_or_default();
        require(
            !stopped && workspace::ROLES.get(completed) == Some(&role),
            "workspace events out of order",
        )?;
        match c.command_type.as_str() {
            workspace::CONSUME => {
                let q: workspace::Consume =
                    serde_json::from_value(c.payload.clone()).map_err(storage)?;
                require(
                    active.is_none() && &q.release == r,
                    "extra or changed workspace ticket",
                )?;
                active = Some((head.to_string(), lab_core::request_hash(c)?, false));
            }
            workspace::NOTE | workspace::OBSERVE => {
                let (issued, request, noted) = active
                    .as_mut()
                    .ok_or_else(|| storage("workspace observation before ticket"))?;
                require(
                    c.payload["consumption_request_sha256"] == *request,
                    "crossed workspace ticket",
                )?;
                if c.command_type == workspace::NOTE {
                    require(!*noted, "duplicate uncertainty")?;
                    *noted = true;
                } else {
                    let q: volume_markers::Observation =
                        serde_json::from_value(c.payload.clone()).map_err(storage)?;
                    require(
                        q.original["consumption_head"] == *issued,
                        "crossed workspace result",
                    )?;
                    let terminal = workspace::bound_terminal(r, &q)?;
                    stopped = terminal["success"] != true;
                    completed += 1;
                    active = None;
                }
            }
            _ => return Err(storage("unexpected workspace event")),
        }
        Ok(())
    })
}
impl Store {
    pub fn open_olmo_public_workspace_disk_clone(
        origin: PausedDiskEnrollment,
        checkpoint: ForwardDiskCheckpoint,
        markers: &volume_markers::Release,
        pair: &paired::Release,
        r: &workspace::Release,
    ) -> Result<Self, LabError> {
        markers.validate()?;
        pair.validate()?;
        r.validate()?;
        require(
            origin.cut.sequence == 1400
                && origin.cut.head == cpu::CLOSED
                && checkpoint.tip.generation == r.generation
                && pair.budget_approval_sha256 == r.budget_approval_sha256
                && markers.budget_approval_sha256 == r.budget_approval_sha256
                && markers.selection_sha256 == r.marker_selection_sha256
                && markers.cpu.input_sha256 == r.cpu.input_sha256,
            "different workspace release, allocation or source cut",
        )?;
        let mount = EnrolledMount::acquire(&origin)?;
        Self::open_profile_on_mount(
            origin,
            mount,
            Some(checkpoint),
            None,
            None,
            SetupHistory::PublicWorkspace(
                Box::new(markers.clone()),
                Box::new(pair.clone()),
                Box::new(r.clone()),
            ),
        )
    }
}
