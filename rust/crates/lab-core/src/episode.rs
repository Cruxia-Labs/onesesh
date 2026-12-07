//! Owner-authored continuation on one investigation. Only an explicit follow-up
//! command can complete an action. Nothing in this reducer queues or runs work.
use super::*;
pub mod forecast;

const AUTHOR: &str = "episode.author_next_action";
const FOLLOWUP: &str = "episode.record_followup_question";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ActionKind {
    RecordFollowupQuestion,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Author {
    session_id: String,
    investigation_id: String,
    kind: ActionKind,
    instruction: String,
    // When omitted, the investigation's original question is the source.
    source_record_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Followup {
    session_id: String,
    investigation_id: String,
    followup_id: String,
    question: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    session_id: String,
    investigation_id: String,
    investigation_version: u64,
    author_command_id: String,
    kind: ActionKind,
    instruction: String,
    source_record_id: Option<String>,
    completed_followup_id: Option<String>,
}

enum Request {
    Author(Author),
    Followup(Followup),
}

pub(super) fn is_command(kind: &str) -> bool {
    matches!(kind, AUTHOR | FOLLOWUP)
}

fn parse(command: &Envelope) -> Result<Request, LabError> {
    match command.command_type.as_str() {
        AUTHOR => {
            let p: Author = payload(&command.payload)?;
            validate_id(&p.session_id)?;
            validate_id(&p.investigation_id)?;
            validate_content(&p.instruction)?;
            if let Some(id) = &p.source_record_id {
                validate_id(id)?;
            }
            Ok(Request::Author(p))
        }
        FOLLOWUP => {
            let p: Followup = payload(&command.payload)?;
            validate_id(&p.session_id)?;
            validate_id(&p.investigation_id)?;
            validate_id(&p.followup_id)?;
            validate_content(&p.question)?;
            Ok(Request::Followup(p))
        }
        _ => Err(invalid("unsupported episode action")),
    }
}

pub(super) fn validate(command: &Envelope) -> Result<(), LabError> {
    parse(command).map(|_| ())
}

fn scoped(
    reader: &impl StateReader,
    session: &str,
    inv: &str,
) -> Result<(Entity, Entity), LabError> {
    validate_id(session)?;
    validate_id(inv)?;
    let (investigation, data) = investigation(reader, inv)?;
    if data.session_id != session {
        return Err(LabError::NotFound("episode unavailable".into()));
    }
    Ok((required(reader, &key("session", session))?, investigation))
}

/// Only this episode's bounded, ordered registry is consulted for record discovery.
pub fn record_registry(reader: &impl StateReader, session: &str, inv: &str) -> Result<records::RegistryData, LabError> {
    scoped(reader, session, inv)?;
    let row = read(reader, &key("scientific_registry", inv))?;
    records::registry_data(row.as_ref(), inv)
}

/// Read one exact grant version in its owning episode, including restrictions
/// inherited from the inputs of a derived result.
pub fn evidence(
    reader: &impl StateReader,
    session: &str,
    inv: &str,
    grant_id: &str,
    version: u64,
) -> Result<science::GrantData, LabError> {
    scoped(reader, session, inv)?;
    let (row, grant) = science::scientific_grant(reader, grant_id)?;
    if grant.investigation_id != inv {
        return Err(LabError::NotFound("episode evidence unavailable".into()));
    }
    if !grant.active || row.version != version {
        return Err(conflict("episode evidence grant changed or was revoked"));
    }
    disclosure::require_granted_evidence(reader, &grant)?;
    Ok(grant)
}

fn source_access(
    reader: &impl StateReader,
    inv: &str,
    source: &Option<String>,
) -> Result<(), LabError> {
    if let Some(id) = source {
        let (_, record) = records::current_record_access(reader, id)?;
        if record.investigation_id != inv {
            return Err(conflict("source is outside the episode"));
        }
    }
    Ok(())
}

fn action_data(entity: &Entity, session: &str, inv: &str) -> Result<Action, LabError> {
    let action: Action = parse_stored(&entity.data)?;
    if action.investigation_id != inv || action.session_id != session {
        return Err(corrupt("episode action ownership differs"));
    }
    Ok(action)
}

pub(super) fn decide(
    command: &Envelope,
    reader: &impl StateReader,
) -> Result<Transition, LabError> {
    let request = parse(command)?;
    let (session, inv) = match &request {
        Request::Author(p) => (&p.session_id, &p.investigation_id),
        Request::Followup(p) => (&p.session_id, &p.investigation_id),
    };
    let (owner, investigation) = scoped(reader, session, inv)?;
    let action_key = key("episode_action", inv);
    for field in [&owner.key, &investigation.key, &action_key] {
        require_precondition(command, field)?;
    }
    let old = read(reader, &action_key)?;
    match request {
        Request::Author(p) => {
            source_access(reader, &p.investigation_id, &p.source_record_id)?;
            let id = p.investigation_id.clone();
            let data = to_value(Action {
                session_id: p.session_id,
                investigation_id: p.investigation_id,
                investigation_version: investigation.version,
                kind: p.kind,
                instruction: p.instruction,
                source_record_id: p.source_record_id,
                author_command_id: command.command_id.clone(),
                completed_followup_id: None,
            })?;
            Ok(one(match old {
                Some(entity) => changed(entity, data)?,
                None => created("episode_action", &id, data),
            }))
        }
        Request::Followup(p) => {
            let entity = old.ok_or_else(|| conflict("no authored action"))?;
            let mut action = action_data(&entity, &p.session_id, &p.investigation_id)?;
            if action.completed_followup_id.is_some()
                || action.investigation_version != investigation.version
            {
                return Err(conflict("action completed or investigation changed"));
            }
            source_access(reader, &p.investigation_id, &action.source_record_id)?;
            absent(reader, &key("episode_followup", &p.followup_id))?;
            let note = created(
                "episode_followup",
                &p.followup_id,
                json!({
                    "followup_id": p.followup_id, "session_id": p.session_id, "investigation_id": p.investigation_id,
                    "question": p.question, "author_command_id": action.author_command_id,
                    "source_record_id": action.source_record_id, "investigation_version": action.investigation_version,
                }),
            );
            action.completed_followup_id = Some(p.followup_id);
            let receipt = json!({"entity_key":note.key,"version":note.version,
                "investigation_id":p.investigation_id,"author_command_id":action.author_command_id});
            Ok(Transition {
                outcome: receipt,
                writes: vec![note, changed(entity, to_value(action)?)?],
            })
        }
    }
}

pub fn followup(
    reader: &impl StateReader,
    session: &str,
    inv: &str,
    id: &str,
) -> Result<Entity, LabError> {
    scoped(reader, session, inv)?;
    validate_id(id)?;
    let note = required(reader, &key("episode_followup", id))?;
    if note.data["session_id"] != session || note.data["investigation_id"] != inv {
        return Err(LabError::NotFound("episode follow-up unavailable".into()));
    }
    let source: Option<String> = parse_stored(&note.data["source_record_id"])?;
    source_access(reader, inv, &source)?;
    Ok(note)
}

pub fn view(reader: &impl StateReader, session: &str, inv: &str) -> Result<Value, LabError> {
    let (owner, investigation) = scoped(reader, session, inv)?;
    let current = read(reader, &key("episode_action", inv))?;
    let version = current.as_ref().map_or(0, |e| e.version);
    let action = match current {
        None => json!({"status":"not_recorded"}),
        Some(entity) => {
            let action = action_data(&entity, session, inv)?;
            match source_access(reader, inv, &action.source_record_id) {
                Err(LabError::Storage(error)) => return Err(LabError::Storage(error)),
                Err(_) => json!({"status":"source_unavailable"}),
                Ok(()) => {
                    let status = if action.completed_followup_id.is_some() {
                        "completed"
                    } else if action.investigation_version != investigation.version {
                        "requires_reauthoring"
                    } else {
                        "pending"
                    };
                    json!({"status":status,"record":action})
                }
            }
        }
    };
    Ok(
        json!({"session_id":session, "session_version":owner.version,
        "investigation":investigation, "action_version":version, "authored_next_action":action,
        "forecast":forecast::view(reader, session, inv)?}),
    )
}

/// Authorize disclosure of one historical owner-authored episode command against
/// current grants. Never substitutes the source of a newer authored action.
pub fn authorize_command_recovery(
    reader: &impl StateReader, session: &str, inv: &str,
    command: &Envelope, writes: &[Entity],
) -> Result<(), LabError> {
    let unavailable = || LabError::NotFound("episode command unavailable".into());
    let access = (|| {
        let request = parse(command)?;
        scoped(reader, session, inv)?;
        match request {
            Request::Author(p) => {
                if p.session_id != session || p.investigation_id != inv { return Err(unavailable()); }
                source_access(reader, inv, &p.source_record_id)?;
            }
            Request::Followup(p) => {
                if p.session_id != session || p.investigation_id != inv { return Err(unavailable()); }
                let note = followup(reader, session, inv, &p.followup_id)?;
                if note.data["followup_id"] != p.followup_id || note.data["question"] != p.question
                    || !writes.iter().any(|written| written == &note)
                { return Err(corrupt("episode command follow-up attribution differs")); }
            }
        }
        Ok(())
    })();
    match access {
        Err(LabError::Storage(error)) => Err(LabError::Storage(error)),
        Err(_) => Err(unavailable()),
        Ok(()) => Ok(()),
    }
}
