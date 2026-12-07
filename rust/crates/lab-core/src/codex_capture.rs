//! Record one page of explicitly selected IDE sources. Every payload contains references only.
use super::*;

fn origin_id(kind: &str, left: &str, right: &str) -> Result<String, LabError> {
    let identity = canonical_bytes(&json!(["catechism-codex/1", kind, left, right]))?;
    Ok(format!("cx-{kind}-{:x}", Sha256::digest(identity)))
}

fn scope(reader: &impl StateReader, session: &str, investigation_id: &str) -> Result<(), LabError> {
    required(reader, &key("session", session))?;
    let investigation = required(reader, &key("investigation", investigation_id))?;
    if investigation.data["session_id"] != session {
        return Err(conflict(
            "selected Codex investigation belongs to another session",
        ));
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Preparation {
    session_id: String,
    investigation_id: String,
    item_id: String,
    grant_id: String,
    artifact_sha256: String,
    size_bytes: u64,
}

pub(super) fn preparation(envelope: &Envelope) -> Result<Preparation, LabError> {
    let p: Preparation = payload(&envelope.payload)?;
    for value in [&p.session_id, &p.investigation_id, &p.item_id] {
        validate_id(value)?;
    }
    validate_digest(&p.artifact_sha256)?;
    if p.grant_id != origin_id("selected-item", &p.investigation_id, &p.item_id)?
        || envelope.command_id != origin_id("prepare-item", &p.investigation_id, &p.item_id)?
        || !(1..=256 * 1024).contains(&p.size_bytes)
        || envelope.expected_head.is_some()
        || envelope.preconditions.len() != 1
        || envelope
            .preconditions
            .get(&key("codex_item_preparation", &p.grant_id))
            != Some(&0)
    {
        return Err(invalid(
            "selected item requires its exact origin, bounded size and creation precondition",
        ));
    }
    Ok(p)
}

pub(super) fn prepare(reader: &impl StateReader, p: Preparation) -> Result<Transition, LabError> {
    scope(reader, &p.session_id, &p.investigation_id)?;
    absent(reader, &key("codex_item_preparation", &p.grant_id))?;
    if read(reader, &key("scientific_grant", &p.grant_id))?.is_some() {
        let (_, grant) = science::scientific_grant(reader, &p.grant_id)?;
        if !grant.active
            || grant.investigation_id != p.investigation_id
            || grant.artifact_sha256 != p.artifact_sha256
            || grant.size_bytes != p.size_bytes
            || grant.provider_disclosure != Some(false)
        {
            return Err(conflict(
                "existing grant differs from the selected source binding",
            ));
        }
    }
    let mut writes = disclosure::restrict_owner_selected(reader, &p.artifact_sha256, p.size_bytes)?;
    let record = to_value(&p)?;
    writes.push(created(
        "codex_item_preparation",
        &p.grant_id,
        record.clone(),
    ));
    let mut outcome = record;
    outcome["source_bytes_verified"] = json!(false);
    outcome["dispatch_authorized"] = json!(false);
    Ok(Transition { writes, outcome })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Item {
    item_id: String,
    grant_id: String,
    grant_version: u64,
    artifact_sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Omission {
    item_id: String,
    reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    session_id: String,
    investigation_id: String,
    stream_id: String,
    previous_cursor: Option<String>,
    cursor: String,
    phase: String,
    items: Vec<Item>,
    omissions: Vec<Omission>,
}

pub(super) fn page(envelope: &Envelope) -> Result<Page, LabError> {
    let p: Page = payload(&envelope.payload)?;
    if envelope.payload.get("previous_cursor").is_none() || p.items.len() + p.omissions.len() > 64 {
        return Err(invalid(
            "expected an explicit previous cursor and at most 64 page entries",
        ));
    }
    for id in [&p.session_id, &p.investigation_id, &p.stream_id, &p.cursor] {
        validate_id(id)?;
    }
    if p.stream_id != origin_id("capture-stream", &p.session_id, &p.investigation_id)?
        || envelope.command_id != origin_id("capture-page", &p.stream_id, &p.cursor)?
        || envelope.expected_head.is_some()
        || envelope.preconditions.len() != 1
    {
        return Err(invalid(
            "capture page requires its canonical stream, page identity and stream precondition",
        ));
    }
    match (p.phase.as_str(), &p.previous_cursor) {
        ("backfill", None) => {}
        ("backfill" | "live", Some(previous)) if previous != &p.cursor => validate_id(previous)?,
        _ => return Err(invalid("invalid Codex capture phase or cursor transition")),
    }
    let mut seen = BTreeSet::new();
    for item in &p.items {
        validate_id(&item.item_id)?;
        validate_id(&item.grant_id)?;
        validate_digest(&item.artifact_sha256)?;
        if item.grant_version == 0
            || item.grant_version > i64::MAX as u64
            || !seen.insert(&item.item_id)
        {
            return Err(invalid(
                "capture requires unique item IDs and positive grant versions",
            ));
        }
    }
    for omission in &p.omissions {
        validate_id(&omission.item_id)?;
        if !seen.insert(&omission.item_id)
            || !matches!(
                omission.reason.as_str(),
                "not_selected" | "outside_grant" | "unavailable" | "redacted" | "uncovered_range"
            )
        {
            return Err(invalid(
                "capture requires unique omitted IDs and a known reason",
            ));
        }
    }
    require_precondition(envelope, &key("codex_capture_stream", &p.stream_id))?;
    Ok(p)
}

fn member_id(stream: &str, source_id: &str) -> Result<String, LabError> {
    Ok(format!(
        "{:x}",
        Sha256::digest(canonical_bytes(&json!([stream, source_id]))?)
    ))
}

pub(super) fn decide(
    envelope: &Envelope,
    reader: &impl StateReader,
    p: Page,
) -> Result<Transition, LabError> {
    scope(reader, &p.session_id, &p.investigation_id)?;
    let stream = read(reader, &key("codex_capture_stream", &p.stream_id))?;
    match (&stream, &p.previous_cursor) {
        (None, None) => {}
        (Some(old), Some(previous))
            if old.data["session_id"] == p.session_id
                && old.data["investigation_id"] == p.investigation_id
                && old.data["cursor"].as_str() == Some(previous)
                && (p.phase == "live" || old.data["phase"] == "backfill") => {}
        _ => {
            return Err(conflict(
                "selected Codex stream scope or previous cursor differs",
            ))
        }
    }
    let page_id = member_id(&p.stream_id, &p.cursor)?;
    absent(reader, &key("codex_capture_page", &page_id))?;
    let stream_data = json!({"session_id":p.session_id, "investigation_id":p.investigation_id,
        "stream_id":p.stream_id, "cursor":p.cursor, "phase":p.phase, "last_page_command_id":envelope.command_id});
    let new_stream = match stream {
        None => created("codex_capture_stream", &p.stream_id, stream_data),
        Some(old) => changed(old, stream_data)?,
    };
    let mut writes = Vec::with_capacity(2 + p.items.len());
    for item in &p.items {
        let (entity, grant) = science::scientific_grant(reader, &item.grant_id)?;
        if entity.version != item.grant_version
            || !grant.active
            || grant.artifact_sha256 != item.artifact_sha256
            || grant.investigation_id != p.investigation_id
        {
            return Err(conflict(
                "captured item grant was withdrawn, changed or belongs to another investigation",
            ));
        }
        disclosure::require_granted_evidence(reader, &grant)?;
        let id = member_id(&p.stream_id, &item.item_id)?;
        let binding = json!({"session_id":p.session_id,"investigation_id":p.investigation_id,
            "stream_id":p.stream_id,"item":item});
        match read(reader, &key("codex_capture_item", &id))? {
            Some(old) if old.data == binding => {}
            Some(_) => return Err(conflict("captured source item changed")),
            None => writes.push(created("codex_capture_item", &id, binding)),
        }
    }
    let outcome = json!({"session_id":p.session_id,"investigation_id":p.investigation_id,
        "stream_id":p.stream_id,"phase":p.phase,"previous_cursor":p.previous_cursor,"cursor":p.cursor,
        "stream_version":new_stream.version,"page_command_id":envelope.command_id,"new_items":writes.len(),
        "overlapping_items":p.items.len()-writes.len(),"omissions":p.omissions.len(),"dispatch_authorized":false});
    let mut document = to_value(p)?;
    document["stream_version"] = json!(new_stream.version);
    document["page_command_id"] = json!(&envelope.command_id);
    writes.push(created("codex_capture_page", &page_id, document));
    writes.push(new_stream);
    Ok(Transition { writes, outcome })
}
