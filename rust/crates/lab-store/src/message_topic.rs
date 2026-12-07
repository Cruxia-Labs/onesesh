use crate::{storage, Receipt, Store};
use lab_core::{decode_record_json, validate_id, Entity, LabError};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};

fn origin(receipt: &Receipt) -> Value {
    json!({"command_id":receipt.command_id,"request_hash":receipt.request_hash,
        "sequence":receipt.sequence,"head":receipt.head})
}

// These keyed joins and the verifier are shared by individual source reads and history pages.
// LEFT JOIN keeps a damaged or missing origin visible to the verifier.
pub(super) const ORIGIN_JOINS: &str = "LEFT JOIN main.events a ON a.sequence=m.created_sequence
    LEFT JOIN main.command_receipts c ON c.command_id=a.command_id AND c.sequence=a.sequence
        AND c.head=a.head AND c.request_hash=a.request_hash";
pub(super) const ORIGIN_COLUMNS: &str =
    "a.event_json,c.command_id,c.request_hash,c.sequence,c.head,c.outcome_json";

pub(super) fn append_origin(
    row: &rusqlite::Row<'_>,
    start: usize,
    message: &Entity,
    sequence: u64,
) -> Result<Receipt, LabError> {
    let text = |i| row.get_ref(i).map_err(storage)?.as_str().map_err(storage);
    let raw = text(start)?;
    let head = text(start + 4)?;
    if crate::event_hash(raw.as_bytes()) != head {
        return Err(storage("message event hash differs"));
    }
    let event: crate::Event = serde_json::from_str(raw).map_err(storage)?;
    let outcome_json = text(start + 5)?;
    let outcome = decode_record_json(outcome_json.as_bytes()).map_err(storage)?;
    let receipt = Receipt {
        command_id: row.get(start + 1).map_err(storage)?,
        request_hash: row.get(start + 2).map_err(storage)?,
        sequence: crate::unsigned(row, start + 3).map_err(storage)?,
        head: head.into(),
        outcome,
    };
    if event.command.command_type != "message.append"
        || event.command.command_id != receipt.command_id
        || event.sequence != sequence
        || event.sequence != receipt.sequence
        || event.request_hash != receipt.request_hash
        || !event.writes.contains(message)
        || event.outcome != receipt.outcome
        || crate::encoded(&receipt.outcome)? != outcome_json
        || receipt.outcome["entity_key"] != message.key
        || receipt.outcome["version"] != 1
        || receipt.outcome["session_version"] != message.data["insertion_session_version"]
    {
        return Err(storage("message origin differs"));
    }
    Ok(receipt)
}

pub(super) fn source(
    connection: &rusqlite::Connection,
    session: &str,
    message: &str,
) -> Result<(String, usize, u64, Receipt), LabError> {
    validate_id(session)?;
    validate_id(message)?;
    let key = format!("message:{message}");
    let row = crate::read_entity(connection, &key)?
        .ok_or_else(|| LabError::NotFound("session message unavailable".into()))?;
    let (sha, bytes, insertion) = lab_core::message_topic::source(&row, session, message)?;
    let mut statement = connection
        .prepare(&format!(
            "SELECT m.created_sequence,{ORIGIN_COLUMNS} FROM main.message_index m {ORIGIN_JOINS}
         WHERE m.message_key=?1 AND m.session_key=?2"
        ))
        .map_err(storage)?;
    let mut rows = statement
        .query(params![key, format!("session:{session}")])
        .map_err(storage)?;
    let proof = rows
        .next()
        .map_err(storage)?
        .ok_or_else(|| storage("missing message origin"))?;
    let receipt = append_origin(proof, 1, &row, crate::unsigned(proof, 0).map_err(storage)?)?;
    Ok((sha, bytes, insertion, receipt))
}

impl Store {
    /// Recover a single owner-account interpretation and its exact message source.
    /// A prior command identifies the immutable version it actually committed.
    pub fn message_topic(
        &self,
        session: &str,
        message: &str,
        command: Option<&str>,
    ) -> Result<Value, LabError> {
        validate_id(session)?;
        validate_id(message)?;
        if let Some(id) = command {
            validate_id(id)?;
        }
        let (sha, bytes, insertion, original) = source(&self.connection, session, message)?;
        let mut result = json!({"schema":"message-topic/1","generation":self.info()?.generation,"session_id":session,
            "message_id":message,"source":{"entity_version":1,"insertion_session_version":insertion,
                "text_sha256":sha,"text_bytes":bytes,"origin":origin(&original)},
            "director_availability":"unavailable","status":"not_supplied","version":0,"author":null,
            "label":null,"origin":null,"previous_command_id":null});
        let topic_key = format!("message_topic:{message}");
        let absent = || LabError::NotFound("topic version unavailable for this message".into());
        let Some(topic) = self.entity(&topic_key)? else {
            return if command.is_some() {
                Err(absent())
            } else {
                Ok(result)
            };
        };
        let current = topic.data["command_id"]
            .as_str()
            .ok_or_else(|| storage("topic origin unavailable"))?;
        let id = command.unwrap_or(current);
        if id != current {
            let exists = self
                .connection
                .query_row(
                    "SELECT 1 FROM command_receipts
                WHERE command_id=?1 AND json_extract(outcome_json,'$.entity_key')=?2",
                    params![id, topic_key],
                    |_| Ok(()),
                )
                .optional()
                .map_err(storage)?;
            if exists.is_none() {
                return Err(absent());
            }
        }
        let rec = self
            .receipt(id)?
            .ok_or_else(|| storage("missing topic receipt"))?;
        let data = &rec.outcome;
        let version = data["version"]
            .as_u64()
            .ok_or_else(|| storage("topic version missing"))?;
        let status_ok = match data["status"].as_str() {
            Some("active") => data["label"]
                .as_str()
                .is_some_and(lab_core::message_topic::valid_label),
            Some("dismissed") => data.get("label") == Some(&Value::Null),
            _ => false,
        };
        let previous_ok = if version == 1 {
            data.get("previous_command_id") == Some(&Value::Null)
        } else {
            data["previous_command_id"]
                .as_str()
                .is_some_and(|previous| validate_id(previous).is_ok() && previous != id)
        };
        if data["entity_key"] != topic_key
            || data["message_id"] != message
            || data["session_id"] != session
            || data["source_sha256"] != sha
            || data["source_bytes"] != bytes
            || data["author"] != "owner"
            || !status_ok
            || !previous_ok
            || version == 0
            || version > topic.version
            || (id == current) != (version == topic.version)
            || rec.sequence <= original.sequence
            || id == current
                && [
                    "session_id",
                    "message_id",
                    "source_sha256",
                    "source_bytes",
                    "label",
                    "status",
                    "author",
                    "previous_command_id",
                ]
                .iter()
                .any(|key| topic.data.get(key) != data.get(key))
        {
            return Err(storage("topic receipt differs from its retained source"));
        }
        for field in [
            "version",
            "label",
            "status",
            "author",
            "previous_command_id",
        ] {
            result[field] = data[field].clone();
        }
        result["origin"] = origin(&rec);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lab_core::Envelope;

    #[test]
    fn current_topic_reads_require_the_original_receipt_and_cannot_authorize_work() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::create(&dir.path().join("lab.db"), "disposable-topic").unwrap();
        let command = |id: &str, kind: &str, p: Value, versions: Value| -> Envelope {
            serde_json::from_value(json!({"schema_version":2,"command_id":id,"type":kind,
                "payload":p,"preconditions":versions}))
            .unwrap()
        };
        for (id, kind, p) in [
            ("make", "session.create", json!({"session_id":"s"})),
            (
                "source",
                "message.append",
                json!({"session_id":"s","message_id":"m","content":"Original"}),
            ),
        ] {
            store.execute(&command(id, kind, p, json!({}))).unwrap();
        }
        let cas = json!({"message_topic:m":0,"message:m":1});
        let original = json!({"session_id":"s","message_id":"m","label":"Scope"});
        let before = store.info().unwrap();
        for (p, versions) in [
            (json!({"session_id":"s","message_id":"m"}), cas.clone()),
            (
                json!({"session_id":"s","message_id":"m","label":"\u{202e}bad"}),
                cas.clone(),
            ),
            (
                json!({"session_id":"s","message_id":"m","label":"x","author":"director"}),
                cas.clone(),
            ),
            (
                json!({"session_id":"s","message_id":"m","label":"x","confidence":1}),
                cas.clone(),
            ),
            (original.clone(), json!({"message_topic:m":0})),
            (original.clone(), json!({"message:m":1})),
        ] {
            assert!(store
                .execute(&command("invalid", "message.set_topic", p, versions))
                .is_err());
            assert_eq!(store.info().unwrap(), before);
        }
        store.connection.execute("UPDATE entities SET data_json=json_set(data_json,'$.content','Changed') WHERE key='message:m'", []).unwrap();
        assert!(matches!(
            store.message_topic("s", "m", None),
            Err(LabError::Storage(_))
        ));
        assert!(matches!(
            store.execute(&command(
                "bad-source",
                "message.set_topic",
                original.clone(),
                cas.clone()
            )),
            Err(LabError::Storage(_))
        ));
        assert_eq!(store.info().unwrap(), before);
        store.connection.execute("UPDATE entities SET data_json=json_set(data_json,'$.content','Original') WHERE key='message:m'", []).unwrap();
        let accepted = store
            .execute(&command("owner-note", "message.set_topic", original, cas))
            .unwrap();
        store
            .connection
            .pragma_update(None, "query_only", true)
            .unwrap();
        let changes = store.connection.total_changes();
        let view = store.message_topic("s", "m", None).unwrap();
        assert_eq!(view["origin"]["head"], accepted.head);
        assert_eq!(view["source"]["origin"]["command_id"], "source");
        assert_eq!(store.connection.total_changes(), changes);
        store
            .connection
            .pragma_update(None, "query_only", false)
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE entities SET data_json=json_set(data_json,'$.label','forged')
            WHERE key='message_topic:m'",
                [],
            )
            .unwrap();
        assert!(matches!(
            store.message_topic("s", "m", None),
            Err(LabError::Storage(_))
        ));
    }
}
