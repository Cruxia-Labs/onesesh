//! Continue from the stopped corrected-storage release without reviving its grants.
use super::*;
use lab_core::olmo_setup::{paired_volume as paired, volume_markers};

pub(super) fn check_suffix(
    conn: &Connection,
    origin: &StoreInfo,
    tip: &StoreInfo,
    previous: &volume_markers::Release,
    release: &paired::Release,
) -> Result<(), LabError> {
    require(
        (1416..=1419).contains(&tip.sequence),
        "unexpected application-smoke checkpoint",
    )?;
    let anchor = StoreInfo {
        sequence: 1416,
        head: paired::ORIGIN.into(),
        ..tip.clone()
    };
    corrected_storage::check_suffix(conn, origin, &anchor, previous)?;
    require(
        read_receipt(conn, corrected_storage::CLOSE)?.is_some_and(|r| {
            r.head == paired::ORIGIN
                && r.sequence == 1416
                && r.request_hash == paired::ORIGIN_REQUEST
        }),
        "corrected-storage closing receipt changed",
    )?;
    let mut issued = None;
    let mut noted = false;
    let mut observed = false;
    corrected_storage::replay_suffix(conn, anchor, tip, |_, c, head| {
        paired::validate(c)?;
        require(!observed, "application smoke has already collected")?;
        match c.command_type.as_str() {
            paired::CONSUME => {
                require(
                    issued.is_none() && &paired::selected_release(c)? == release,
                    "extra ticket or different selection",
                )?;
                issued = Some(head.to_string());
            }
            paired::NOTE | paired::OBSERVE => {
                require(
                    issued.is_some() && issued.as_deref() == c.payload["consumption_head"].as_str(),
                    "crossed smoke ticket",
                )?;
                if c.command_type == paired::NOTE {
                    require(!noted, "duplicate uncertain result")?;
                    noted = true;
                } else {
                    require(
                        c.payload["original"]["selection_sha256"] == release.selection_sha256,
                        "different observation selection",
                    )?;
                    observed = true;
                }
            }
            _ => return Err(storage("unselected application smoke event")),
        }
        Ok(())
    })
}

impl Store {
    pub fn open_olmo_paired_volume_disk_clone(
        origin: PausedDiskEnrollment,
        checkpoint: ForwardDiskCheckpoint,
        previous: &volume_markers::Release,
        release: &paired::Release,
    ) -> Result<Self, LabError> {
        previous.validate()?;
        release.validate()?;
        require(
            origin.cut.sequence == 1400
                && origin.cut.head == cpu::CLOSED
                && checkpoint.tip.generation == lab_core::olmo_setup::mount_layout::GENERATION
                && release.budget_approval_sha256 == previous.budget_approval_sha256,
            "different paused origin, budget or generation",
        )?;
        let mount = EnrolledMount::acquire(&origin)?;
        Self::open_profile_on_mount(
            origin,
            mount,
            Some(checkpoint),
            None,
            None,
            SetupHistory::Paired(Box::new(previous.clone()), Box::new(release.clone())),
        )
    }
}
