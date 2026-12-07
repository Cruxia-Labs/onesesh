//! Indexed, read-only recovery of the two owner-authored episode commands.
use super::*;

impl Store {
    pub fn episode_command(&self, session: &str, investigation: &str, id: &str) -> Result<Value, LabError> {
        lab_core::validate_id(session)?;
        lab_core::validate_id(investigation)?;
        lab_core::validate_id(id)?;
        let missing = || LabError::NotFound("episode command unavailable".into());
        let row: Option<(u64,String,String,String,String,String)> = self.connection.query_row(
            "SELECT sequence,command_id,request_hash,previous_head,event_json,head FROM events WHERE command_id=?1",
            [id], |r| Ok((unsigned(r,0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))
        ).optional().map_err(storage)?;
        let Some((sequence,command_id,hash,previous,raw,head)) = row else { return Err(missing()); };
        let event: Event = serde_json::from_value(decode_record_json(raw.as_bytes()).map_err(storage)?).map_err(storage)?;
        // No generic event or administrative/provider command disclosure.
        if !matches!(event.command.command_type.as_str(), "episode.author_next_action" | "episode.record_followup_question") {
            return Err(missing());
        }
        let info = self.info()?;
        let receipt = read_receipt(&self.connection,id)?.ok_or_else(||storage("episode command receipt missing"))?;
        if event.schema_version != SCHEMA_VERSION || event.generation != info.generation
            || sequence == 0 || sequence > info.sequence || event.sequence != sequence
            || command_id != id || event.command.command_id != id
            || event.request_hash != hash || event.previous_head != previous
            || encoded(&event)? != raw || event_hash(raw.as_bytes()) != head
            || request_hash(&event.command)? != hash
            || receipt.command_id != id || receipt.request_hash != hash
            || receipt.sequence != sequence || receipt.head != head || receipt.outcome != event.outcome
            || event.command.expected_head.as_ref().is_some_and(|h| h != &previous)
        { return Err(storage("episode command event/receipt linkage differs")); }
        lab_core::validate_envelope(&event.command).map_err(storage)?;
        let sql_sequence = i64::try_from(sequence).map_err(storage)?;
        // Check both adjacent links (or the current head for the latest event)
        // without replaying or rewriting the journal.
        let predecessor = if sequence == 1 { genesis(&info.generation)? } else {
            self.connection.query_row("SELECT head FROM events WHERE sequence=?1", [sql_sequence-1], |r|r.get::<_,String>(0)).map_err(storage)?
        };
        if predecessor != previous || sequence == info.sequence && head != info.head {
            return Err(storage("episode command chain linkage differs"));
        }
        if sequence < info.sequence {
            let successor_previous: String = self.connection.query_row(
                "SELECT previous_head FROM events WHERE sequence=?1", [sql_sequence.checked_add(1).ok_or_else(||storage("episode command sequence overflow"))?], |r|r.get(0)
            ).map_err(storage)?;
            if successor_previous != head {
                return Err(storage("episode command successor linkage differs"));
            }
        }
        lab_core::episode::authorize_command_recovery(&SqlReader(&self.connection),session,investigation,&event.command,&event.writes)?;
        Ok(json!({"schema":"episode-command/1","generation":info.generation,"head":info.head,
            "session_id":session,"investigation_id":investigation,"read_only":true,
            "command":event.command,"receipt":receipt}))
    }
}

#[cfg(test)]
#[path="episode_command_tests.rs"]
mod tests;
