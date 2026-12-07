//! Owner navigation from a human session. The temporary lookup contains only
//! membership. Questions and modes are read from the canonical entity rows.
use crate::{episode_progress::check_tip, field, read_entity, storage, Store};
use lab_core::{validate_digest, validate_id, LabError};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

const MEMBERS: &str =
    "SELECT json_extract(e.data_json,'$.session_id') AS session_id, i.key AS entity_key
    FROM investigation_current i JOIN entities e ON e.key=i.key";

// Built on a verified store, using its existing investigation projection. The
// session on an investigation is immutable. A transaction that rolls back its
// investigation creation also rolls back the trigger's membership insert.
pub(crate) fn install_index(connection: &Connection) -> Result<(), LabError> {
    connection.execute_batch(&format!("
        CREATE TEMP TABLE session_investigations (
            session_id TEXT NOT NULL, entity_key TEXT NOT NULL,
            PRIMARY KEY (session_id,entity_key)
        ) WITHOUT ROWID;
        INSERT INTO temp.session_investigations {MEMBERS};
        CREATE TEMP TRIGGER remember_session_investigation AFTER INSERT ON main.investigation_current
        BEGIN
            INSERT INTO session_investigations(session_id,entity_key)
            SELECT json_extract(data_json,'$.session_id'), key FROM entities WHERE key=NEW.key;
        END;")).map_err(storage)
}

pub(crate) fn verify_index(connection: &Connection) -> Result<(), LabError> {
    let mismatch: bool = connection
        .query_row(
            &format!(
                "
        SELECT EXISTS(SELECT 1 FROM (
            {MEMBERS} UNION ALL SELECT session_id,entity_key FROM temp.session_investigations
        ) GROUP BY session_id,entity_key HAVING COUNT(*) != 2)"
            ),
            [],
            |row| row.get(0),
        )
        .map_err(storage)?;
    if mismatch {
        return Err(storage(
            "session investigation index differs from retained memberships",
        ));
    }
    Ok(())
}

const PAGE: &str = "SELECT entity_key FROM temp.session_investigations
    WHERE session_id=?1 AND entity_key>?2 ORDER BY entity_key LIMIT ?3";

impl Store {
    /// Return the active routing choice and its original receipt. The first read
    /// of an untouched session observes version zero without creating an entity.
    pub fn session_focus(&self, session: &str) -> Result<Value, LabError> {
        validate_id(session)?;
        let owner = self.entity(&format!("session:{session}"))?
            .ok_or_else(|| LabError::NotFound("session unavailable".into()))?;
        if field(&owner, "session_id")? != session {
            return Err(storage("invalid session identity"));
        }
        let key = format!("session_focus:{session}");
        let mut result = json!({"schema":"session-focus/1","session_id":session,
            "version":0,"investigation_id":null,"origin":null});
        if let Some(focus) = self.entity(&key)? {
            let origin: String = self.connection.query_row(
                "SELECT e.command_id FROM entities s JOIN events e ON e.sequence=s.updated_sequence WHERE s.key=?1",
                [&key], |row| row.get(0)
            ).map_err(storage)?;
            let receipt = self.receipt(&origin)?.ok_or_else(|| storage("focus origin receipt missing"))?;
            let target = focus.data.get("investigation_id").ok_or_else(|| storage("missing focus target"))?;
            if focus.data["session_id"] != session || receipt.outcome["entity_key"] != key
                || receipt.outcome["version"] != focus.version || receipt.outcome["session_id"] != session
                || receipt.outcome.get("investigation_id") != Some(target) {
                return Err(storage("current focus disagrees with its receipt"));
            }
            result["version"] = json!(focus.version);
            result["investigation_id"] = target.clone();
            result["origin"] = json!({"command_id":receipt.command_id,"request_hash":receipt.request_hash,
                "sequence":receipt.sequence,"head":receipt.head});
        }
        Ok(result)
    }

    /// Called under the owner's store lock. An existing session with no
    /// investigations returns an empty page. A stale continuation is explicit.
    pub fn session_investigations(
        &self,
        session: &str,
        limit: usize,
        after: Option<&str>,
        expected_head: Option<&str>,
    ) -> Result<Value, LabError> {
        validate_id(session)?;
        if !(1..=20).contains(&limit) || after.is_some() && expected_head.is_none() {
            return Err(LabError::Invalid(
                "expected a limit of 1..20 and a pinned head for a continuation".into(),
            ));
        }
        if let Some(head) = expected_head {
            validate_digest(head)?;
        }
        if let Some(id) = after {
            validate_id(id)?;
        }
        let conn = &self.connection;
        let owner = read_entity(conn, &format!("session:{session}"))?
            .ok_or_else(|| LabError::NotFound("session unavailable".into()))?;
        if owner.kind != "session" || owner.data["session_id"] != session {
            return Err(storage("invalid session identity"));
        }
        let info = self.info()?;
        check_tip(conn, &info.head)?;
        if expected_head.is_some_and(|head| head != info.head) {
            return Err(LabError::Conflict(
                "session investigation list changed; reopen the first page".into(),
            ));
        }
        let lower = after
            .map(|id| format!("investigation:{id}"))
            .unwrap_or_default();
        if after.is_some() {
            let anchor = conn.query_row(
                "SELECT 1 FROM temp.session_investigations WHERE session_id=?1 AND entity_key=?2",
                params![session, lower], |_| Ok(())
            ).optional().map_err(storage)?;
            if anchor.is_none() {
                return Err(LabError::Conflict(
                    "investigation cursor is outside the selected session".into(),
                ));
            }
        }
        let mut stmt = conn.prepare(PAGE).map_err(storage)?;
        let keys = stmt
            .query_map(params![session, lower, (limit + 1) as i64], |row| {
                row.get::<_, String>(0)
            })
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        let mut items = Vec::with_capacity(keys.len().min(limit));
        for key in keys.iter().take(limit) {
            let entity =
                read_entity(conn, key)?.ok_or_else(|| storage("indexed investigation missing"))?;
            let id = field(&entity, "investigation_id")?;
            let mode = field(&entity, "mode")?;
            if entity.kind != "investigation"
                || *key != format!("investigation:{id}")
                || field(&entity, "session_id")? != session
                || !matches!(mode, "exploration" | "planning" | "execution")
            {
                return Err(storage("indexed investigation binding differs"));
            }
            items.push(json!({"investigation_id":id,"question":field(&entity,"question")?,"mode":mode,"version":entity.version}));
        }
        let next = if keys.len() > limit {
            items
                .last()
                .and_then(|item| item["investigation_id"].as_str())
        } else {
            None
        };
        Ok(
            json!({"schema":"session-investigations/1", "read_only":true, "session_id":session,
            "generation":info.generation,"head":info.head,"items":items,"next_cursor":next}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lab_core::Envelope;
    use std::collections::BTreeMap;

    fn execute(store: &mut Store, id: &str, kind: &str, payload: Value) {
        let mut preconditions = BTreeMap::new();
        if kind == "investigation.mode" {
            let investigation = payload["investigation_id"].as_str().unwrap();
            preconditions.insert(format!("investigation:{investigation}"), 1);
        }
        let command = Envelope {
            schema_version: 2,
            command_id: id.into(),
            expected_head: None,
            preconditions,
            command_type: kind.into(),
            payload,
        };
        store.execute(&command).unwrap();
    }

    #[test]
    fn session_investigations_index_is_bounded_read_only_and_rebuilt_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lab.db");
        let mut store = Store::create(&path, "test-generation").unwrap();
        for session in ["mine", "another", "empty"] {
            execute(
                &mut store,
                session,
                "session.create",
                json!({"session_id":session}),
            );
        }
        for (session, id) in [("mine", "b"), ("another", "foreign"), ("mine", "a")] {
            execute(
                &mut store,
                id,
                "investigation.create",
                json!({"session_id":session,"investigation_id":id,"question":format!("Question {id}")}),
            );
        }
        execute(
            &mut store,
            "plan-a",
            "investigation.mode",
            json!({"investigation_id":"a","mode":"planning"}),
        );
        let info = store.info().unwrap();
        let changes = store.connection.total_changes();
        assert_eq!(
            store
                .session_investigations("empty", 20, None, None)
                .unwrap()["items"],
            json!([])
        );
        let first = store.session_investigations("mine", 1, None, None).unwrap();
        assert_eq!(
            first["items"],
            json!([{"investigation_id":"a","question":"Question a","mode":"planning","version":2}])
        );
        assert_eq!(first["next_cursor"], "a");
        let head = Some(info.head.as_str());
        let last = store
            .session_investigations("mine", 1, Some("a"), head)
            .unwrap();
        assert_eq!(last["items"][0]["investigation_id"], "b");
        assert!(last["next_cursor"].is_null());
        assert!(matches!(
            store.session_investigations("mine", 1, Some("foreign"), head),
            Err(LabError::Conflict(_))
        ));
        assert!(matches!(
            store.session_investigations("missing", 1, None, None),
            Err(LabError::NotFound(_))
        ));
        assert!(matches!(
            store.session_investigations("mine", 1, Some("a"), None),
            Err(LabError::Invalid(_))
        ));
        assert_eq!(store.connection.total_changes(), changes);
        assert_eq!(store.info().unwrap(), info);

        let sql = format!("EXPLAIN QUERY PLAN {PAGE}");
        let plan: String = store
            .connection
            .query_row(&sql, params!["mine", "investigation:a", 2], |r| r.get(3))
            .unwrap();
        assert!(
            plan.contains("SEARCH") && plan.contains("PRIMARY KEY"),
            "{plan}"
        );

        execute(
            &mut store,
            "plan-b",
            "investigation.mode",
            json!({"investigation_id":"b","mode":"planning"}),
        );
        assert!(matches!(
            store.session_investigations("mine", 1, Some("a"), head),
            Err(LabError::Conflict(_))
        ));
        store.verify().unwrap();
        let expected = store
            .session_investigations("mine", 20, None, None)
            .unwrap();
        store
            .connection
            .execute(
                "DELETE FROM temp.session_investigations WHERE session_id='mine'",
                [],
            )
            .unwrap();
        assert!(verify_index(&store.connection).is_err());
        drop(store);
        let store = Store::open(&path, "test-generation").unwrap();
        assert_eq!(
            store
                .session_investigations("mine", 20, None, None)
                .unwrap(),
            expected
        );
        store.verify().unwrap();
    }
}
