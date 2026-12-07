//! Reopen the approved four-operation storage stage on the recovered authority.
use super::*;
use lab_core::olmo_setup::{mount_layout, volume_markers};

pub const OPEN: &str = "olmo-corrected-storage-window-open-01";
pub const CLOSE: &str = "olmo-corrected-storage-window-close-01";
pub const ORIGIN_HEAD: &str = "d357b0cfcd80e5c9f78e175afd81edb708161c0e9bc513a31e4bceadae399261";
const ORIGIN_REQUEST: &str = "8d2ed058eea3a8e4beb13065fd5423e464a506c1ee562facdcc450661dbc0411";
const ORIGIN_SEQUENCE: u64 = 1408;

pub fn validate_window(command: &Envelope) -> Result<(), LabError> {
    lab_core::validate_envelope(command)?;
    let (paused, version) = match command.command_id.as_str() {
        OPEN if command.expected_head.as_deref() == Some(ORIGIN_HEAD) => (false, 278),
        CLOSE if command.expected_head.is_some() => (true, 279),
        _ => return Err(storage("unselected corrected storage window transition")),
    };
    require(
        command.command_type == "lab.pause"
            && command.payload == json!({"paused":paused})
            && command.preconditions.len() == 1
            && command.preconditions.get("lab:control") == Some(&version),
        "different corrected storage control or precondition",
    )
}

pub(super) fn check_suffix(
    conn: &Connection,
    origin: &StoreInfo,
    tip: &StoreInfo,
    release: &volume_markers::Release,
) -> Result<(), LabError> {
    require(
        tip.sequence >= ORIGIN_SEQUENCE
            && tip.sequence <= ORIGIN_SEQUENCE + 2 + volume_markers::RECEIPT_IDS.len() as u64,
        "checkpoint is outside the bounded storage stage",
    )?;
    let anchor = StoreInfo {
        sequence: ORIGIN_SEQUENCE,
        head: ORIGIN_HEAD.into(),
        ..tip.clone()
    };
    super::mount_layout::check_suffix(conn, origin, &anchor)?;
    let diagnostic = read_receipt(conn, mount_layout::RECOVERY_OBSERVE_ID)?
        .ok_or_else(|| storage("diagnostic collection missing"))?;
    require(
        diagnostic.sequence == anchor.sequence
            && diagnostic.head == anchor.head
            && diagnostic.request_hash == ORIGIN_REQUEST
            && diagnostic.outcome["terminal"]["original_sha256"]
                == mount_layout::RECOVERY_TERMINAL_SHA,
        "retained diagnostic receipt differs",
    )?;
    let mut paused = true;
    replay_suffix(conn, anchor, tip, |current, c, _| {
        let id = c.command_id.as_str();
        require(
            current.sequence != ORIGIN_SEQUENCE || id == OPEN,
            "different storage opening",
        )?;
        if c.command_type == "lab.pause" {
            validate_window(c)?;
            require((id == OPEN) == paused, "invalid storage pause history")?;
            paused = id == CLOSE;
        } else {
            volume_markers::validate_command(c, release)?;
            require(
                !paused || !c.command_type.starts_with("olmo_setup.consume_"),
                "storage claim recorded during pause",
            )?;
        }
        Ok(())
    })?;
    require(
        read_entity(conn, "lab:control")?.is_some_and(|v| v.data == json!({"paused":paused})),
        "storage history and control differ",
    )
}

/// Verify each original committed event and receipt before applying a profile's command constraints.
pub(super) fn replay_suffix(
    conn: &Connection,
    anchor: StoreInfo,
    tip: &StoreInfo,
    mut validate: impl FnMut(&StoreInfo, &Envelope, &str) -> Result<(), LabError>,
) -> Result<(), LabError> {
    let mut query = conn
        .prepare(
            "SELECT sequence,command_id,request_hash,previous_head,event_json,head
        FROM events WHERE sequence>?1 AND sequence<=?2 ORDER BY sequence",
        )
        .map_err(storage)?;
    let mut rows = query
        .query([integer(anchor.sequence)?, integer(tip.sequence)?])
        .map_err(storage)?;
    let mut current = anchor;
    while let Some(row) = rows.next().map_err(storage)? {
        let sequence: i64 = row.get(0).map_err(storage)?;
        let id: String = row.get(1).map_err(storage)?;
        let request_hash: String = row.get(2).map_err(storage)?;
        let previous: String = row.get(3).map_err(storage)?;
        let body: String = row.get(4).map_err(storage)?;
        let head: String = row.get(5).map_err(storage)?;
        let event: Event = serde_json::from_str(&body).map_err(storage)?;
        let c = &event.command;
        let receipt =
            read_receipt(conn, &id)?.ok_or_else(|| storage("storage stage receipt absent"))?;
        require(
            sequence == integer(current.sequence + 1)?
                && previous == current.head
                && c.expected_head.as_ref() == Some(&current.head)
                && c.command_id == id
                && event.generation == tip.generation
                && event.sequence == current.sequence + 1
                && event.previous_head == previous
                && event.request_hash == request_hash
                && lab_core::request_hash(c)? == request_hash
                && event.outcome == receipt.outcome
                && event_hash(body.as_bytes()) == head
                && receipt.head == head
                && receipt.sequence == current.sequence + 1
                && receipt.request_hash == request_hash,
            "broken corrected storage history or receipt",
        )?;
        validate(&current, c, &head)?;
        current.head = head;
        current.sequence += 1;
    }
    require(&current == tip, "recovery history and selected tip differ")
}

impl Store {
    pub fn open_olmo_corrected_storage_disk_clone(
        origin: PausedDiskEnrollment,
        checkpoint: ForwardDiskCheckpoint,
        release: &volume_markers::Release,
    ) -> Result<Self, LabError> {
        release.validate()?;
        require(
            origin.cut.sequence == 1400
                && origin.cut.head == cpu::CLOSED
                && checkpoint.tip.generation == mount_layout::GENERATION,
            "wrong corrected storage origin",
        )?;
        let mount = EnrolledMount::acquire(&origin)?;
        Self::open_profile_on_mount(
            origin,
            mount,
            Some(checkpoint),
            None,
            None,
            SetupHistory::Corrected(Box::new(release.clone())),
        )
    }
}
