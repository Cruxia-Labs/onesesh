// A qualified release may bind exactly one supervisor-selected owner decision.
// These bytes are generated only from verified release-preparation inputs.
use super::Window;

pub(super) struct Selection {
    pub owner: &'static str,
    pub retired_physical: &'static str,
    pub earliest: u64,
    pub latest: u64,
}

pub(super) const SELECTED: Option<Selection> = Some(Selection { owner: "0f1b3889db210d8f6d08c5e0f4a021e71a11f95ed3d742e66ee619588bd24c56", retired_physical:"70f4e57bbe448bd96d7aa6c73eb3038e74156d04a346d4d7f285d52a9c3ede76", earliest:1796328996, latest:1796510520 });

pub(super) fn admits(w: &Window) -> bool {
    let Some(policy) = SELECTED else { return false; };
    crate::olmo_recovery::parent_replication::selected(w)
        && w.schema == "olmo-corrected-gpu-window/2"
        && w.authorized_window_sha256.as_deref() == Some(policy.owner)
        && w.role_window_sha256 != policy.retired_physical
        && w.start_unix_seconds >= policy.earliest
        && w.end_unix_seconds <= policy.latest
        && w.end_unix_seconds.checked_sub(w.start_unix_seconds)
            .is_some_and(|seconds| (1..=7200).contains(&seconds))
}
