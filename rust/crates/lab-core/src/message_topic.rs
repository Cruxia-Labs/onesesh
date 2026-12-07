//! Optional metadata submitted by the owner account. This command has no scientific or operational effect.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Set {
    session_id: String,
    message_id: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    label: Option<String>,
}

pub fn valid_label(label: &str) -> bool {
    // Unicode 15.0 format characters, matching the historical palette's Python
    // 3.12 category Cf check. Rust strings cannot contain Unicode surrogates.
    fn format_char(c: char) -> bool {
        matches!(c as u32, 0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x890..=0x891 |
            0x8e2 | 0x180e | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2064 |
            0x2066..=0x206f | 0xfeff | 0xfff9..=0xfffb | 0x110bd | 0x110cd |
            0x13430..=0x1343f | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a | 0xe0001 | 0xe0020..=0xe007f)
    }
    (1..=160).contains(&label.len())
        && label.trim() == label
        && !label.chars().any(|c| c.is_control() || format_char(c))
}

pub(crate) fn parse(envelope: &Envelope) -> Result<Set, LabError> {
    let p: Set = payload(&envelope.payload)?;
    validate_id(&p.session_id)?;
    validate_id(&p.message_id)?;
    if p.label.as_deref().is_some_and(|s| !valid_label(s)) {
        return Err(invalid(
            "expected a plain, trimmed topic label of 1..160 UTF-8 bytes",
        ));
    }
    if envelope.preconditions.get(&key("message", &p.message_id)) != Some(&1) {
        return Err(invalid(
            "topic requires the immutable source message version",
        ));
    }
    require_precondition(envelope, &key("message_topic", &p.message_id))?;
    Ok(p)
}

pub fn source(
    entity: &Entity,
    session: &str,
    message: &str,
) -> Result<(String, usize, u64), LabError> {
    if entity.kind != "message"
        || entity.version != 1
        || entity.key != key("message", message)
        || entity.data["session_id"] != session
        || entity.data["message_id"] != message
    {
        return Err(LabError::NotFound("session message unavailable".into()));
    }
    let content = entity.data["content"]
        .as_str()
        .ok_or_else(|| corrupt("invalid message content"))?;
    validate_content(content)?;
    let insertion = entity.data["insertion_session_version"]
        .as_u64()
        .filter(|v| *v >= 2)
        .ok_or_else(|| corrupt("invalid message insertion version"))?;
    Ok((
        format!("{:x}", Sha256::digest(content.as_bytes())),
        content.len(),
        insertion,
    ))
}

pub(crate) fn decide(
    reader: &impl StateReader,
    envelope: &Envelope,
    p: Set,
) -> Result<Transition, LabError> {
    let message = required(reader, &key("message", &p.message_id))?;
    let (source_sha256, source_bytes, _) = source(&message, &p.session_id, &p.message_id)?;
    let prior = read(reader, &key("message_topic", &p.message_id))?;
    let previous = if let Some(row) = &prior {
        if row.data["source_sha256"] != source_sha256
            || row.data["source_bytes"] != source_bytes
            || row.data["session_id"] != p.session_id
            || row.data["message_id"] != p.message_id
        {
            return Err(corrupt("topic source differs"));
        }
        Some(
            row.data["command_id"]
                .as_str()
                .ok_or_else(|| corrupt("missing topic origin"))?,
        )
    } else {
        None
    };
    if p.label.is_none() && !prior.as_ref().is_some_and(|r| r.data["status"] == "active") {
        return Err(conflict("dismissal requires an active topic label"));
    }
    let mut data = json!({"session_id":p.session_id,"message_id":p.message_id,"label":p.label,
        "author":"owner","status":if p.label.is_some() {"active"}else{"dismissed"},
        "previous_command_id":previous,"source_sha256":source_sha256,"source_bytes":source_bytes});
    let mut outcome = data.clone();
    data["command_id"] = json!(envelope.command_id);
    let entity = match prior {
        Some(row) => changed(row, data)?,
        None => created("message_topic", &p.message_id, data),
    };
    outcome["entity_key"] = json!(entity.key);
    outcome["version"] = json!(entity.version);
    Ok(Transition {
        writes: vec![entity],
        outcome,
    })
}
