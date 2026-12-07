//! Navigation by the immutable routing choice at message insertion.
use crate::message_topic::{append_origin, ORIGIN_COLUMNS, ORIGIN_JOINS};
use crate::{check_limit, episode_progress::check_tip, integer, read_entity, storage, Store};
use lab_core::{decode_record_json, validate_digest, validate_id, Entity, LabError};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

// Only locators are cached. The message body remains in its original entity.
pub(crate) fn install_index(conn: &Connection) -> Result<(), LabError> {
    conn.execute_batch("
        CREATE TEMP VIEW retained_message_routes AS SELECT m.session_key,
            CASE
                WHEN json_type(e.data_json,'$.routing_focus_version') IS NULL
                    AND json_type(e.data_json,'$.routing_investigation_id') IS NULL THEN 'legacy'
                WHEN json_type(e.data_json,'$.routing_focus_version')='integer' THEN
                    CASE json_type(e.data_json,'$.routing_investigation_id')
                        WHEN 'null' THEN 'general'
                        WHEN 'text' THEN 'investigation:' || json_extract(e.data_json,'$.routing_investigation_id')
                    END
            END AS route, m.created_sequence, m.message_key
            FROM main.message_index m JOIN main.entities e ON e.key=m.message_key;
        CREATE TEMP TABLE session_message_routes (
            session_key TEXT NOT NULL, route TEXT NOT NULL, created_sequence INTEGER NOT NULL,
            message_key TEXT NOT NULL, PRIMARY KEY(session_key,route,created_sequence)
        ) WITHOUT ROWID;
        INSERT INTO temp.session_message_routes SELECT * FROM temp.retained_message_routes;
        CREATE TEMP TRIGGER remember_message_route AFTER INSERT ON main.message_index
        BEGIN
            INSERT INTO session_message_routes SELECT * FROM retained_message_routes
                WHERE created_sequence=NEW.created_sequence;
        END;").map_err(storage)
}

pub(crate) fn verify_index(conn: &Connection) -> Result<(), LabError> {
    let mismatch: bool = conn.query_row("
        SELECT EXISTS(SELECT 1 FROM (
            SELECT * FROM temp.retained_message_routes UNION ALL SELECT * FROM temp.session_message_routes
        ) GROUP BY session_key,route,created_sequence,message_key HAVING COUNT(*) != 2)",
        [], |row| row.get(0)).map_err(storage)?;
    if mismatch {
        return Err(storage(
            "message routing index differs from retained messages",
        ));
    }
    Ok(())
}

// SQLite can walk this composite primary key in either direction. The left join makes a
// missing original an error instead of silently removing that message from its page.
const ROUTE_AND_MESSAGE: &str = "FROM temp.session_message_routes r
    LEFT JOIN main.message_index m ON m.message_key=r.message_key
        AND m.session_key=r.session_key AND m.created_sequence=r.created_sequence
    LEFT JOIN main.entities e ON e.key=m.message_key AND e.updated_sequence=m.created_sequence";
const MAX_WIRE_CURSOR: u64 = (1 << 53) - 1;

#[derive(Clone, Copy)]
enum HistoryCursor {
    After(u64),
    Before(Option<u64>),
}

impl HistoryCursor {
    fn query(self) -> String {
        let order = match self {
            Self::After(_) => "ASC",
            Self::Before(_) => "DESC",
        };
        format!("SELECT r.created_sequence,e.key,e.kind,e.version,e.data_json,{ORIGIN_COLUMNS}
            {ROUTE_AND_MESSAGE} {ORIGIN_JOINS}
            WHERE r.session_key=?1 AND r.route=?2 AND r.created_sequence>?3 AND r.created_sequence<=?4
            ORDER BY r.created_sequence {order} LIMIT ?5")
    }
}

impl Store {
    pub fn message_history(
        &self,
        session: &str,
        view: &str,
        investigation: Option<&str>,
        after: u64,
        snapshot: Option<&str>,
        limit: usize,
    ) -> Result<Value, LabError> {
        self.history_page(
            session,
            view,
            investigation,
            HistoryCursor::After(after),
            snapshot,
            limit,
        )
    }

    /// Most recent matching originals, in chronological order. An older page is exclusive
    /// of its oldest previously returned message and belongs to the same historical snapshot.
    pub fn recent_message_history(
        &self,
        session: &str,
        view: &str,
        investigation: Option<&str>,
        before: Option<u64>,
        snapshot: Option<&str>,
        limit: usize,
    ) -> Result<Value, LabError> {
        self.history_page(
            session,
            view,
            investigation,
            HistoryCursor::Before(before),
            snapshot,
            limit,
        )
    }

    fn history_page(
        &self,
        session: &str,
        view: &str,
        investigation: Option<&str>,
        cursor: HistoryCursor,
        snapshot: Option<&str>,
        limit: usize,
    ) -> Result<Value, LabError> {
        validate_id(session)?;
        check_limit(limit)?;
        let anchor = match cursor {
            HistoryCursor::After(after) => integer(after)?,
            HistoryCursor::Before(None) => 0,
            HistoryCursor::Before(Some(before)) if (1..=MAX_WIRE_CURSOR).contains(&before) => {
                before as i64
            }
            HistoryCursor::Before(Some(_)) => {
                return Err(LabError::Invalid("invalid message cursor".into()))
            }
        };
        if anchor > 0 && snapshot.is_none() {
            return Err(LabError::Invalid(
                "continuing message history requires its snapshot".into(),
            ));
        }
        if let Some(head) = snapshot {
            validate_digest(head)?;
        }
        let conn = &self.connection;
        let owner = format!("session:{session}");
        let entity = read_entity(conn, &owner)?
            .ok_or_else(|| LabError::NotFound("session unavailable".into()))?;
        if entity.kind != "session" || entity.data["session_id"] != session {
            return Err(storage("invalid session identity"));
        }
        let route = match (view, investigation) {
            ("investigation", Some(id)) => {
                validate_id(id)?;
                let key = format!("investigation:{id}");
                let target = read_entity(conn, &key)?;
                if !target.is_some_and(|e| {
                    e.kind == "investigation"
                        && e.data["investigation_id"] == id
                        && e.data["session_id"] == session
                }) {
                    return Err(LabError::NotFound(
                        "session investigation unavailable".into(),
                    ));
                }
                key
            }
            ("general" | "legacy", None) => view.to_owned(),
            _ => {
                return Err(LabError::Invalid(
                    "expected investigation, general or legacy routing selection".into(),
                ))
            }
        };
        let current = self.info()?;
        check_tip(conn, &current.head)?;
        let head = snapshot.unwrap_or(&current.head);
        let cut: i64 = conn
            .query_row("SELECT sequence FROM events WHERE head=?1", [head], |r| {
                r.get(0)
            })
            .optional()
            .map_err(storage)?
            .ok_or_else(|| LabError::Conflict("message snapshot unavailable".into()))?;
        if anchor > 0 {
            let found: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM temp.session_message_routes
                     WHERE session_key=?1 AND route=?2 AND created_sequence=?3 AND created_sequence<=?4)",
                params![owner,route,anchor,cut], |r| r.get(0)).map_err(storage)?;
            if !found {
                return Err(LabError::Conflict(
                    "message cursor is outside this selection".into(),
                ));
            }
        }
        let (low, high) = match cursor {
            HistoryCursor::After(_) => (anchor, cut),
            HistoryCursor::Before(None) => (0, cut),
            HistoryCursor::Before(Some(_)) => (0, anchor - 1),
        };
        let mut statement = conn.prepare(&cursor.query()).map_err(storage)?;
        let mut rows = statement
            .query(params![owner, route, low, high, (limit + 1) as i64])
            .map_err(storage)?;
        let mut next = anchor;
        let mut items = Vec::with_capacity(limit);
        let mut has_more = false;
        while let Some(row) = rows.next().map_err(storage)? {
            if items.len() == limit {
                has_more = true;
                break;
            }
            next = row.get(0).map_err(storage)?;
            let raw: String = row.get(4).map_err(storage)?;
            let item = Entity {
                key: row.get(1).map_err(storage)?,
                kind: row.get(2).map_err(storage)?,
                version: crate::unsigned(row, 3).map_err(storage)?,
                data: decode_record_json(raw.as_bytes()).map_err(storage)?,
            };
            let version = item.data.get("routing_focus_version");
            let target = item.data.get("routing_investigation_id");
            let matches = match view {
                "legacy" => version.is_none() && target.is_none(),
                "general" => {
                    version.and_then(Value::as_u64).is_some() && target == Some(&Value::Null)
                }
                _ => {
                    version.and_then(Value::as_u64).is_some_and(|v| v > 0)
                        && target.and_then(Value::as_str) == investigation
                }
            };
            if item.kind != "message"
                || item.version != 1
                || item.data["session_id"] != session
                || !matches
            {
                return Err(storage("message differs from routing index"));
            }
            append_origin(row, 5, &item, next as u64)?;
            items.push(item);
        }
        let (schema, key) = match cursor {
            HistoryCursor::After(_) => ("session-message-history/1", "next_cursor"),
            HistoryCursor::Before(_) => {
                if next > MAX_WIRE_CURSOR as i64 {
                    return Err(storage("message cursor exceeds its wire limit"));
                }
                items.reverse();
                ("session-recent-message-history/1", "previous_cursor")
            }
        };
        Ok(
            json!({"schema":schema,"session_id":session,"view":view,"investigation_id":investigation,
            "generation":current.generation,"snapshot":head,"items":items,(key):next,"has_more":has_more}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn either_direction_checks_original_messages_and_only_for_returned_items() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&temp.path().join("lab.db"), "generated-origin").unwrap();
        let original = "Café, Καλημέρα!\nSecond line.";
        for (id, kind, payload) in [
            ("s", "session.create", json!({"session_id":"s"})),
            (
                "a",
                "message.append",
                json!({"session_id":"s","message_id":"a","content":original}),
            ),
            (
                "b",
                "message.append",
                json!({"session_id":"s","message_id":"b","content":"newer legacy message"}),
            ),
            (
                "c",
                "message.append",
                json!({"session_id":"s","message_id":"c","content":"explicit general","routing_focus_version":0}),
            ),
        ] {
            let command = serde_json::from_value(json!({
                "schema_version":2,"command_id":id,"type":kind,"payload":payload
            }))
            .unwrap();
            store.execute(&command).unwrap();
        }
        let conn = &store.connection;
        let sources: Vec<String> = conn
            .prepare(
                "SELECT json_extract(a.event_json,'$.command.type') FROM message_index m
             JOIN events a ON a.sequence=m.created_sequence ORDER BY m.created_sequence",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(sources, ["message.append"; 3]);
        let forward = |n| store.message_history("s", "legacy", None, 0, None, n);
        let recent = |n| store.recent_message_history("s", "legacy", None, None, None, n);
        assert_eq!(
            forward(2).unwrap()["items"][0]["data"]["content"]
                .as_str()
                .unwrap()
                .as_bytes(),
            original.as_bytes()
        );

        for corruption in [
            // A valid entity-shaped edit keeps all checks on the routing fields satisfied.
            "UPDATE entities SET data_json=json_set(data_json,'$.content','different original') WHERE key='message:a';",
            "UPDATE temp.session_message_routes SET message_key='message:b' WHERE message_key='message:a';",
            "UPDATE entities SET updated_sequence=4 WHERE key='message:a';",
            // Simulate damaged immutable data only inside this disposable rollback scope.
            "DROP TRIGGER events_no_update; UPDATE events SET event_json=event_json || ' ' WHERE command_id='a';",
            "DROP TRIGGER receipts_no_update; UPDATE command_receipts SET outcome_json='{}' WHERE command_id='a';",
            "DROP TRIGGER receipts_no_delete; DELETE FROM command_receipts WHERE command_id='a';",
        ] {
            conn.execute_batch("SAVEPOINT damaged").unwrap();
            conn.execute_batch(corruption).unwrap();
            conn.pragma_update(None, "query_only", true).unwrap();
            let changes = conn.total_changes();
            assert!(matches!(forward(2), Err(LabError::Storage(_))), "{corruption}");
            assert!(matches!(recent(2), Err(LabError::Storage(_))), "{corruption}");
            let latest = recent(1).unwrap();
            assert_eq!(latest["items"][0]["key"], "message:b");
            assert_eq!(latest["has_more"], true);
            assert_eq!(store.recent_message_history("s","general",None,None,None,1).unwrap()["items"][0]["key"], "message:c");
            assert_eq!(changes, conn.total_changes());
            conn.pragma_update(None, "query_only", false).unwrap();
            conn.execute_batch("ROLLBACK TO damaged; RELEASE damaged").unwrap();
        }
        assert_eq!(recent(2).unwrap()["items"], forward(2).unwrap()["items"]);
    }

    #[test]
    fn page_seeks_the_entire_routing_key_and_detects_divergent_index() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::create(&temp.path().join("lab.db"), "generated-index").unwrap();
        for (id, kind, payload) in [
            ("s", "session.create", json!({"session_id":"s"})),
            (
                "m",
                "message.append",
                json!({"session_id":"s","message_id":"m","content":"Generated"}),
            ),
        ] {
            let command = serde_json::from_value(json!({
                "schema_version":2, "command_id":id, "type":kind, "payload":payload
            }))
            .unwrap();
            store.execute(&command).unwrap();
        }
        let conn = &store.connection;
        for cursor in [HistoryCursor::After(2), HistoryCursor::Before(Some(1000))] {
            let explain: Vec<String> = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {}", cursor.query()))
                .unwrap()
                .query_map(
                    params!["session:s", "investigation:a", 2, 1000, 11],
                    |row| row.get(3),
                )
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert!(
                explain.iter().any(|r| r.contains("SEARCH")
                    && r.contains("PRIMARY KEY")
                    && r.contains(
                        "session_key=? AND route=? AND created_sequence>? AND created_sequence<?"
                    )),
                "{explain:?}"
            );
            assert!(explain
                .iter()
                .all(|r| !r.contains("SCAN") && !r.contains("TEMP B-TREE")));
        }
        conn.pragma_update(None, "query_only", true).unwrap();
        let before = conn.total_changes();
        let page = store
            .message_history("s", "legacy", None, 0, None, 1)
            .unwrap();
        assert_eq!(page["items"][0]["key"], "message:m");
        let tail = store
            .recent_message_history("s", "legacy", None, None, None, 1)
            .unwrap();
        assert_eq!(tail["items"], page["items"]);
        assert_eq!(before, conn.total_changes());
        conn.pragma_update(None, "query_only", false).unwrap();
        conn.execute("INSERT INTO temp.session_message_routes VALUES('session:s','legacy',1,'message:missing')",[]).unwrap();
        assert!(verify_index(conn).is_err());
        assert!(store
            .recent_message_history("s", "legacy", None, None, None, 2)
            .is_err());
    }
}
