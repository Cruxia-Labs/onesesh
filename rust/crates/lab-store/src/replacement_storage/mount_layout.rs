use super::*;
use lab_core::olmo_setup::mount_layout as diag;

pub fn validate_olmo_mount_layout_command(c: &Envelope) -> Result<(), LabError> {
    lab_core::validate_envelope(c)?;
    if c.command_type == "lab.pause" {
        let (paused, previous) = match c.command_id.as_str() {
            diag::OPEN if c.expected_head.as_deref() == Some(diag::CLOSED) => (false, 276),
            diag::CLOSE => (true, 277),
            _ => return Err(storage("unselected mount diagnostic pause command")),
        };
        require(
            c.expected_head.is_some()
                && c.preconditions.len() == 1
                && c.preconditions.get("lab:control") == Some(&previous)
                && c.payload == json!({"paused":paused}),
            "mount diagnostic control version or selection differs",
        )
    } else {
        diag::validate(c)
    }
}

pub(super) fn check_suffix(
    conn: &Connection,
    origin: &StoreInfo,
    tip: &StoreInfo,
) -> Result<(), LabError> {
    require(
        origin.sequence == 1400
            && origin.head == cpu::CLOSED
            && tip.generation == diag::GENERATION
            && (1404..=1409).contains(&tip.sequence),
        "mount diagnostic checkpoint is not in enrolled range",
    )?;
    let baseline = StoreInfo {
        sequence: 1404,
        head: diag::CLOSED.into(),
        ..origin.clone()
    };
    check_cpu_suffix(conn, origin, &baseline)?;
    let close = read_receipt(conn, CPU_WINDOW_CLOSE)?.ok_or_else(|| storage("CPU close absent"))?;
    require(
        close.sequence == baseline.sequence && close.head == baseline.head,
        "different failure close",
    )?;
    let mut stmt=conn.prepare("SELECT sequence,previous_head,event_json,head FROM events WHERE sequence>1404 AND sequence<=?1 ORDER BY sequence").map_err(storage)?;
    let mut head = baseline.head;
    let mut sequence = 1404;
    let mut rows = stmt.query([integer(tip.sequence)?]).map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        let seq = u64::try_from(row.get::<_, i64>(0).map_err(storage)?).map_err(storage)?;
        let previous: String = row.get(1).map_err(storage)?;
        let raw: String = row.get(2).map_err(storage)?;
        let next: String = row.get(3).map_err(storage)?;
        let event: Event = serde_json::from_str(&raw).map_err(storage)?;
        let c = &event.command;
        require(
            seq == sequence + 1
                && previous == head
                && c.expected_head.as_deref() == Some(&head)
                && event_hash(raw.as_bytes()) == next
                && (seq != 1405 || c.command_id == diag::OPEN),
            "wrong mount diagnostic history",
        )?;
        validate_olmo_mount_layout_command(c)?;
        sequence = seq;
        head = next;
    }
    require(
        tip.head == head && tip.sequence == sequence,
        "wrong diagnostic tip",
    )
}

impl Store {
    pub fn open_olmo_mount_layout_disk_clone(
        origin: PausedDiskEnrollment,
        checkpoint: ForwardDiskCheckpoint,
    ) -> Result<Self, LabError> {
        require(
            origin.cut.sequence == 1400 && origin.cut.head == cpu::CLOSED,
            "wrong mount diagnostic enrollment",
        )?;
        let mount = EnrolledMount::acquire(&origin)?;
        Self::open_profile_on_mount(origin, mount, Some(checkpoint), None, None, SetupHistory::Diagnostic)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mount_layout_scope_enforces_closed_anchor_exact_request_and_distinct_close() {
        let mut c = Envelope {
            schema_version: 2,
            command_id: diag::OPEN.into(),
            command_type: "lab.pause".into(),
            expected_head: Some(diag::CLOSED.into()),
            preconditions: [("lab:control".into(), 276)].into(),
            payload: json!({"paused":false}),
        };
        validate_olmo_mount_layout_command(&c).unwrap();
        c.expected_head = Some("0".repeat(64));
        assert!(validate_olmo_mount_layout_command(&c).is_err());
        c.command_id = diag::CLOSE.into();
        c.payload = json!({"paused":true});
        c.preconditions.insert("lab:control".into(), 277);
        validate_olmo_mount_layout_command(&c).unwrap();
        c.command_type = diag::CONSUME.into();
        c.command_id = diag::CONSUME_ID.into();
        c.preconditions.insert("budget:legacy".into(), 1);
        c.preconditions.insert(lab_core::olmo_setup::KEY.into(), 15);
        c.payload = json!({"request_sha256":diag::REQUEST_SHA,"guest_sha256":diag::GUEST_SHA});
        validate_olmo_mount_layout_command(&c).unwrap();
        assert!(validate_olmo_cpu_command(&c).is_err());
        c.payload["request_sha256"] = json!("f".repeat(64));
        assert!(validate_olmo_mount_layout_command(&c).is_err());
    }
}
