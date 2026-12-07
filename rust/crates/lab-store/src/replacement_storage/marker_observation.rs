//! Reopen the single metadata observation from the already collected preparation failure.
use super::*;
use lab_core::olmo_setup::{
    marker_observation as observation, paired_volume as paired, public_workspace as workspace,
    volume_markers,
};

const ORIGIN_SEQUENCE: u64 = 1420;
const ORIGIN_HEAD: &str = "82cd3bc615781dac4ff7de2292f047eee572b60a4cfe634550c1472001feca12";
const ORIGIN_REQUEST: &str = "ac891628d2face964ac1109ef591dc7c97066851ae56b347fc9710632c54a2cd";

pub(super) struct Releases {
    markers: volume_markers::Release,
    pair: paired::Release,
    workspace: workspace::Release,
    observation: observation::Release,
}

#[cfg(test)]
mod tests;

impl Releases {
    pub(super) fn from_retained_setup(d: &lab_core::olmo_setup::Data) -> Result<Self, LabError> {
        let missing = || storage("missing previous CPU storage release");
        Ok(Self {
            markers: d.volume_markers.as_ref().ok_or_else(missing)?.release.clone(),
            pair: d.paired_volume.as_ref().ok_or_else(missing)?.release.clone(),
            workspace: d.public_workspace.as_ref().ok_or_else(missing)?.release.clone(),
            observation: d.marker_observation.as_ref().ok_or_else(missing)?.release.clone(),
        })
    }

    pub(super) fn check_suffix(
        &self,
        conn: &Connection,
        origin: &StoreInfo,
        tip: &StoreInfo,
    ) -> Result<(), LabError> {
        require(
            (ORIGIN_SEQUENCE..=ORIGIN_SEQUENCE + 3).contains(&tip.sequence),
            "outside marker observation checkpoint",
        )?;
        let anchor = StoreInfo {
            sequence: ORIGIN_SEQUENCE,
            head: ORIGIN_HEAD.into(),
            ..tip.clone()
        };
        public_workspace::check_suffix(
            conn,
            origin,
            &anchor,
            &self.markers,
            &self.pair,
            &self.workspace,
        )?;
        check_predecessor(conn, &self.observation)?;
        replay_observation(conn, anchor, tip, &self.observation)
    }
}

fn check_predecessor(conn: &Connection, release: &observation::Release) -> Result<(), LabError> {
    require(
        release.predecessor_command_id == workspace::id("prepare", "observed")
            && release.predecessor_head == ORIGIN_HEAD
            && release.predecessor_request_sha256 == ORIGIN_REQUEST
            && read_receipt(conn, &release.predecessor_command_id)?.is_some_and(|receipt| {
                receipt.sequence == ORIGIN_SEQUENCE
                    && receipt.head == release.predecessor_head
                    && receipt.request_hash == release.predecessor_request_sha256
                    && receipt.outcome["terminal"]["success"] == false
            }),
        "marker observation source differs from the collected preparation failure",
    )
}

fn replay_observation(
    conn: &Connection,
    anchor: StoreInfo,
    tip: &StoreInfo,
    release: &observation::Release,
) -> Result<(), LabError> {
    let mut issued = None;
    let mut noted = false;
    let mut observed = false;
    corrected_storage::replay_suffix(conn, anchor, tip, |_, command, head| {
        observation::validate(command)?;
        require(!observed, "marker observation already collected")?;
        match command.command_type.as_str() {
            observation::CONSUME => {
                let q: observation::Consume =
                    serde_json::from_value(command.payload.clone()).map_err(storage)?;
                require(
                    issued.is_none() && q.release == *release,
                    "extra or changed marker observation ticket",
                )?;
                issued = Some((head.to_string(), lab_core::request_hash(command)?));
            }
            observation::NOTE | observation::OBSERVE => {
                let (owner_head, owner_request) = issued
                    .as_ref()
                    .ok_or_else(|| storage("marker observation before its ticket"))?;
                require(
                    command.payload["consumption_request_sha256"].as_str()
                        == Some(owner_request.as_str()),
                    "crossed marker observation ticket",
                )?;
                if command.command_type == observation::NOTE {
                    require(!noted, "duplicate marker observation uncertainty")?;
                    noted = true;
                } else {
                    let q: volume_markers::Observation =
                        serde_json::from_value(command.payload.clone()).map_err(storage)?;
                    let terminal = observation::bound_terminal(release, &q, owner_head)?;
                    require(
                        read_receipt(conn, &command.command_id)?
                            .is_some_and(|receipt| receipt.outcome["terminal"] == terminal),
                        "marker observation original differs from its retained result",
                    )?;
                    observed = true;
                }
            }
            _ => return Err(storage("unselected marker observation event")),
        }
        Ok(())
    })
}

impl Store {
    pub fn open_olmo_marker_observation_disk_clone(
        origin: PausedDiskEnrollment,
        checkpoint: ForwardDiskCheckpoint,
        markers: &volume_markers::Release,
        pair: &paired::Release,
        workspace: &workspace::Release,
        diagnostic: &observation::Release,
    ) -> Result<Self, LabError> {
        Self::open_enrolled_workspace_profile(origin, checkpoint, markers, pair, workspace, diagnostic, None)
    }

    pub fn open_enrolled_workspace_profile(
        origin: PausedDiskEnrollment,
        checkpoint: ForwardDiskCheckpoint,
        markers: &volume_markers::Release,
        pair: &paired::Release,
        workspace: &workspace::Release,
        diagnostic: &observation::Release,
        successor: Option<&lab_core::olmo_setup::bound_workspace::Release>,
    ) -> Result<Self, LabError> {
        markers.validate()?;
        pair.validate()?;
        workspace.validate()?;
        diagnostic.validate()?;
        require(
            origin.cut.sequence == 1400
                && origin.cut.head == cpu::CLOSED
                && checkpoint.tip.generation == diagnostic.generation
                && diagnostic.generation == workspace.generation
                && diagnostic.budget_approval_sha256 == workspace.budget_approval_sha256
                && pair.budget_approval_sha256 == workspace.budget_approval_sha256
                && markers.budget_approval_sha256 == workspace.budget_approval_sha256
                && markers.selection_sha256 == workspace.marker_selection_sha256
                && markers.cpu.input_sha256 == workspace.cpu.input_sha256
                && diagnostic.marker_selection_sha256 == markers.selection_sha256
                && diagnostic
                    .marker_sha256s
                    .iter()
                    .zip(["scratch", "publication"])
                    .all(|(pin, role)| {
                        markers
                            .selection
                            .markers
                            .get(role)
                            .is_some_and(|grant| grant.content_sha256 == *pin)
                    }),
            "different source cut, budget or enrolled marker observation inputs",
        )?;
        let history = Box::new(Releases {
            markers: markers.clone(),
            pair: pair.clone(),
            workspace: workspace.clone(),
            observation: diagnostic.clone(),
        });
        let profile = match successor {
            Some(r) => {
                r.validate_production()?;
                require(r.generation == diagnostic.generation
                    && r.budget_approval_sha256 == diagnostic.budget_approval_sha256
                    && r.marker_selection_sha256 == diagnostic.marker_selection_sha256
                    && r.marker_sha256s == diagnostic.marker_sha256s
                    && r.cpu.input_sha256 == workspace.cpu.input_sha256,
                    "workspace successor differs from enrolled budget or volumes")?;
                SetupHistory::BoundWorkspace(history, Box::new(r.clone()))
            }
            None => SetupHistory::MarkerObservation(history),
        };
        let mount = EnrolledMount::acquire(&origin)?;
        Self::open_profile_on_mount(
            origin,
            mount,
            Some(checkpoint),
            None,
            None,
            profile,
        )
    }
}
