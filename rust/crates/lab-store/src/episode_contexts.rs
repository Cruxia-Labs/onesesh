//! Read-only lookup of retained contexts. Their identity, owner and creation
//! sequence are immutable. The disposable index contains no access decisions.
use crate::{context::ContextViewSnapshot, storage, unsigned, Store};
use lab_core::{context::ResearchContextData, validate_digest, validate_id, LabError};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

const MEMBERS: &str = "SELECT json_extract(data_json,'$.bindings.human_session_id'),
    json_extract(data_json,'$.bindings.investigation_id'),updated_sequence,key
    FROM main.entities WHERE kind='research_context'";
const PAGE: &str = "SELECT c.sequence,c.entity_key,e.updated_sequence FROM temp.episode_contexts c
    LEFT JOIN main.entities e ON e.key=c.entity_key WHERE c.session=?1 AND c.investigation=?2
    AND c.sequence<=?3 ORDER BY c.sequence DESC LIMIT ?4";
const WIRE_SEQUENCE_MAX: u64 = (1 << 53) - 1;

pub(crate) fn install_index(connection: &Connection) -> Result<(), LabError> {
    connection.execute_batch(&format!("
        CREATE TEMP TABLE episode_contexts (
            session TEXT NOT NULL, investigation TEXT NOT NULL, sequence INTEGER NOT NULL CHECK(sequence>0),
            entity_key TEXT NOT NULL, PRIMARY KEY(session,investigation,sequence)
        ) WITHOUT ROWID;
        INSERT INTO temp.episode_contexts {MEMBERS};
        CREATE TEMP TRIGGER remember_episode_context AFTER INSERT ON main.entities WHEN NEW.kind='research_context'
        BEGIN
          INSERT INTO episode_contexts VALUES(json_extract(NEW.data_json,'$.bindings.human_session_id'),
            json_extract(NEW.data_json,'$.bindings.investigation_id'),NEW.updated_sequence,NEW.key);
        END;")).map_err(storage)
}

pub(crate) fn verify_index(connection: &Connection) -> Result<(), LabError> {
    let mismatch: bool = connection.query_row(&format!("SELECT EXISTS(SELECT 1 FROM (
        SELECT session,investigation,sequence,entity_key FROM temp.episode_contexts UNION ALL {MEMBERS}
        ) GROUP BY session,investigation,sequence,entity_key HAVING COUNT(*) != 2)"), [], |r| r.get(0)).map_err(storage)?;
    if mismatch {
        return Err(storage("context index differs from retained records"));
    }
    Ok(())
}

impl Store {
    fn context_scope(
        &self,
        generation: &str,
        session: &str,
        investigation: &str,
        expected_head: Option<&str>,
    ) -> Result<crate::StoreInfo, LabError> {
        validate_id(generation)?;
        let info = self.progress_scope(session, investigation)?;
        if generation != info.generation {
            return Err(LabError::Conflict(
                "different episode authority generation".into(),
            ));
        }
        if let Some(head) = expected_head {
            validate_digest(head)?;
            if head != info.head {
                return Err(LabError::Conflict("context page head changed".into()));
            }
        }
        Ok(info)
    }

    pub fn episode_contexts(
        &self,
        generation: &str,
        session: &str,
        investigation: &str,
        limit: usize,
        before: Option<u64>,
        expected_head: Option<&str>,
    ) -> Result<Value, LabError> {
        if !(1..=32).contains(&limit)
            || before.is_some_and(|n| !(1..=WIRE_SEQUENCE_MAX).contains(&n))
            || before.is_some() && expected_head.is_none()
        {
            return Err(LabError::Invalid(
                "invalid context page or missing continuation head".into(),
            ));
        }
        let info = self.context_scope(generation, session, investigation, expected_head)?;
        if let Some(anchor) = before {
            let found = self
                .connection
                .query_row(
                    "SELECT 1 FROM temp.episode_contexts
                WHERE session=?1 AND investigation=?2 AND sequence=?3",
                    params![session, investigation, anchor as i64],
                    |_| Ok(()),
                )
                .optional()
                .map_err(storage)?;
            if found.is_none() {
                return Err(LabError::Conflict(
                    "context cursor outside this investigation".into(),
                ));
            }
        }
        let upper = before.map_or(i64::MAX, |n| n as i64 - 1);
        let mut stmt = self.connection.prepare(PAGE).map_err(storage)?;
        let keys = stmt
            .query_map(
                params![session, investigation, upper, (limit + 1) as i64],
                |r| Ok((unsigned(r, 0)?, r.get::<_, String>(1)?, unsigned(r, 2)?)),
            )
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        let mut items = Vec::with_capacity(keys.len().min(limit));
        for (sequence, key, original_sequence) in keys.iter().take(limit) {
            let row = self
                .entity(key)?
                .ok_or_else(|| storage("indexed context missing"))?;
            let data: ResearchContextData = serde_json::from_value(row.data).map_err(storage)?;
            if sequence != original_sequence
                || *sequence > WIRE_SEQUENCE_MAX
                || row.kind != "research_context"
                || row.version != 1
                || data.bindings.human_session_id != session
                || data.bindings.investigation_id != investigation
                || data.policy.investigation_id != investigation
                || *key != format!("research_context:{}", data.policy.context_id)
            {
                return Err(storage("indexed context binding differs"));
            }
            let item = match self.check_context_access(&data) {
                Ok(()) => {
                    json!({"accessible":true,"sequence":sequence,"context_id":data.policy.context_id,
                    "route":data.policy.route,"request_bytes":data.request_bytes,"manifest_bytes":data.manifest_bytes})
                }
                Err(LabError::Conflict(_)) => json!({"accessible":false,"sequence":sequence}),
                Err(LabError::NotFound(_)) => {
                    return Err(storage("retained context dependency missing"))
                }
                Err(error) => return Err(error),
            };
            items.push(item);
        }
        let next = (keys.len() > limit).then(|| keys[limit - 1].0);
        Ok(
            json!({"schema":"episode-contexts/1","read_only":true,"generation":info.generation,
            "session_id":session,"investigation_id":investigation,"head":info.head,"items":items,"next_before_sequence":next}),
        )
    }

    pub fn episode_context(
        &self,
        generation: &str,
        session: &str,
        investigation: &str,
        id: &str,
    ) -> Result<ContextViewSnapshot, LabError> {
        validate_id(id)?;
        self.context_scope(generation, session, investigation, None)?;
        let unavailable = || LabError::NotFound("episode context unavailable".into());
        let row = self
            .entity(&format!("research_context:{id}"))?
            .ok_or_else(unavailable)?;
        if row.data["bindings"]["human_session_id"] != session
            || row.data["bindings"]["investigation_id"] != investigation
            || row.data["policy"]["investigation_id"] != investigation
        {
            return Err(unavailable());
        }
        self.context_snapshot(row, crate::context::ReadScope::Episode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_withdrawn_after_read_redacts_only_the_scoped_final_check() {
        use crate::{context::ContextAdmission, scientific::ScientificAdmission};
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::create(&dir.path().join("context.db"), "fixture").unwrap();
        let command =
            |id: &str, kind: &str, payload: Value, preconditions: Value| -> lab_core::Envelope {
                serde_json::from_value(json!({"schema_version":2, "command_id":id, "type":kind,
                "payload":payload,"expected_head":null,"preconditions":preconditions}))
                .unwrap()
            };
        store
            .execute(&command(
                "session",
                "session.create",
                json!({"session_id":"s"}),
                json!({}),
            ))
            .unwrap();
        store
            .execute(&command(
                "investigation",
                "investigation.create",
                json!({"session_id":"s","investigation_id":"i","question":"Generated question?"}),
                json!({}),
            ))
            .unwrap();
        store
            .execute(&command(
                "question",
                "message.append",
                json!({"session_id":"s","message_id":"m","content":"Generated question?"}),
                json!({}),
            ))
            .unwrap();

        let source = store.artifacts().put(b"Generated observation").unwrap();
        let grant = |store: &mut Store, active: bool, previous: u64| {
            let envelope = command(
                if active { "grant" } else { "withdraw" },
                "science.grant",
                json!({"investigation_id":"i","grant_id":"g","active":active,"artifact_sha256":source.sha256}),
                json!({"scientific_grant:g":previous}),
            );
            let ScientificAdmission::Pending(prepared) =
                store.scientific_admission(&envelope).unwrap()
            else {
                panic!("new grant command expected")
            };
            store
                .execute_scientific(prepared.verify().unwrap())
                .unwrap();
        };
        grant(&mut store, true, 0);
        let retain = command(
            "retain",
            "context.retain",
            json!({"context_id":"c","investigation_id":"i","message_ids":["m"],
            "inventory_grant_ids":["g"],"include_scientific_head":false,"route":"anthropic_direct","max_output_tokens":64,
            "max_source_bytes":1024,"ordered_ids":["grant:g"],"pinned_ids":[],"excluded_ids":[]}),
            json!({"message:m":1,"scientific_grant:g":1,"research_context:c":0}),
        );
        let ContextAdmission::Pending(prepared) = store.context_admission(&retain).unwrap() else {
            panic!("new context expected")
        };
        store.execute_context(prepared.compile().unwrap()).unwrap();

        // Both handlers have finished loading the same original bytes off the writer.
        let episode = store
            .episode_context("fixture", "s", "i", "c")
            .unwrap()
            .read()
            .unwrap();
        let owner = store.context_view("c").unwrap().read().unwrap();
        assert_eq!(episode.request_bytes, owner.request_bytes);
        assert_eq!(episode.manifest_bytes, owner.manifest_bytes);
        episode.recheck(&store).unwrap();
        owner.recheck(&store).unwrap();

        // Interleave an ordinary withdrawal before either final check.
        grant(&mut store, false, 1);
        let unavailable = LabError::NotFound("episode context unavailable".into());
        assert_eq!(episode.recheck(&store), Err(unavailable.clone()));
        assert_eq!(
            store.episode_context("fixture", "s", "i", "c").err(),
            Some(unavailable)
        );
        assert!(matches!(owner.recheck(&store), Err(LabError::Conflict(_))));

        // A corrupt durable grant is a storage fault on both surfaces.
        store
            .connection
            .execute(
                "UPDATE entities SET data_json='{}' WHERE key='scientific_grant:g'",
                [],
            )
            .unwrap();
        assert!(matches!(episode.recheck(&store), Err(LabError::Storage(_))));
        assert!(matches!(owner.recheck(&store), Err(LabError::Storage(_))));
    }

    #[test]
    fn context_directory_uses_scope_and_sequence_index() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(&dir.path().join("context.db"), "directory-fixture").unwrap();
        let query = format!("EXPLAIN QUERY PLAN {PAGE}");
        let plan: String = store
            .connection
            .query_row(&query, params!["session", "investigation", 123, 2], |r| {
                r.get(3)
            })
            .unwrap();
        assert!(
            plan.contains("SEARCH") && plan.contains("PRIMARY KEY") && plan.contains("sequence<"),
            "{plan}"
        );
        verify_index(&store.connection).unwrap();
        store
            .connection
            .execute(
                "INSERT INTO temp.episode_contexts VALUES('session','investigation',1,'invalid')",
                [],
            )
            .unwrap();
        assert!(matches!(
            verify_index(&store.connection),
            Err(LabError::Storage(_))
        ));
    }
}
