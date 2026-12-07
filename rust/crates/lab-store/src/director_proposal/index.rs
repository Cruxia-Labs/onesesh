//! The index contains only immutable, completed proposal locators. Access is checked on read.
use crate::{storage, Store};
use lab_core::LabError;
use rusqlite::{params, Connection, OptionalExtension};

pub(crate) fn install(connection: &Connection) -> Result<(), LabError> {
    connection.execute_batch("
        CREATE TEMP VIEW retained_director_locators AS SELECT
            json_extract(b.data_json,'$.calls[0].action.observation.human_session_id') AS session,
            json_extract(b.data_json,'$.calls[0].action.observation.source.message_id') AS message,
            json_extract(b.data_json,'$.calls[0].action.observation.investigation_id') AS investigation,
            r.updated_sequence AS sequence,json_extract(b.data_json,'$.batch_id') AS batch,r.key AS result_key
            FROM main.entities r JOIN main.entities b
                ON b.key='investigator_tool_batch:'||json_extract(r.data_json,'$.batch_id')
            WHERE r.key >= 'investigator_tool_result:' AND r.key < 'investigator_tool_result;'
                AND r.kind='investigator_tool_result' AND json_extract(r.data_json,'$.status')='completed'
                AND json_extract(r.data_json,'$.call_index')=0 AND b.kind='investigator_tool_batch'
                AND json_extract(b.data_json,'$.turn_index')=0 AND json_array_length(b.data_json,'$.calls')=1
                AND json_extract(b.data_json,'$.calls[0].action.kind')='propose_message_topic';
        CREATE TEMP TABLE director_locators (
            session TEXT NOT NULL, message TEXT NOT NULL, investigation TEXT NOT NULL, sequence INTEGER NOT NULL,
            batch TEXT NOT NULL, result_key TEXT NOT NULL, PRIMARY KEY(session,message,sequence)
        ) WITHOUT ROWID;
        CREATE INDEX temp.director_locators_episode ON director_locators(session,message,investigation,sequence);
        INSERT INTO director_locators SELECT * FROM retained_director_locators;
        CREATE TEMP TRIGGER remember_resolved_director_proposal AFTER INSERT ON main.entities
            WHEN NEW.kind='investigator_tool_result'
            BEGIN INSERT INTO director_locators SELECT * FROM retained_director_locators WHERE result_key=NEW.key; END;
    ").map_err(storage)
}

pub(crate) fn verify(connection: &Connection) -> Result<(), LabError> {
    let differs: bool = connection.query_row("
        SELECT EXISTS(SELECT 1 FROM (
            SELECT * FROM temp.director_locators UNION ALL SELECT * FROM temp.retained_director_locators
        ) GROUP BY session,message,investigation,sequence,batch,result_key HAVING COUNT(*) != 2)",
        [], |r| r.get(0)).map_err(storage)?;
    if differs {
        return Err(storage(
            "director proposal index differs from retained results",
        ));
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
pub(super) struct Locator {
    pub(super) investigation: String,
    pub(super) batch: String,
    result_key: String,
    sequence: u64,
}

pub(super) struct Selection {
    session: String,
    message: String,
    scope: Option<String>,
    locator: Locator,
}
const LATEST: &str = "SELECT investigation,batch,result_key,sequence FROM temp.director_locators
    WHERE session=?1 AND message=?2 ORDER BY sequence DESC LIMIT 1";
const LATEST_SCOPED: &str =
    "SELECT investigation,batch,result_key,sequence FROM temp.director_locators INDEXED BY director_locators_episode
    WHERE session=?1 AND message=?2 AND investigation=?3 ORDER BY sequence DESC LIMIT 1";
fn latest(
    connection: &Connection,
    session: &str,
    message: &str,
    scope: Option<&str>,
) -> Result<Option<Locator>, LabError> {
    let row = |r: &rusqlite::Row<'_>| {
        Ok(Locator {
            investigation: r.get(0)?,
            batch: r.get(1)?,
            result_key: r.get(2)?,
            sequence: crate::unsigned(r, 3)?,
        })
    };
    let result = match scope {
        Some(investigation) => {
            connection.query_row(LATEST_SCOPED, params![session, message, investigation], row)
        }
        None => connection.query_row(LATEST, params![session, message], row),
    };
    result.optional().map_err(storage)
}
impl Selection {
    pub(super) fn recheck(&self, connection: &Connection) -> Result<(), LabError> {
        if latest(
            connection,
            &self.session,
            &self.message,
            self.scope.as_deref(),
        )?
        .as_ref()
            != Some(&self.locator)
        {
            return Err(LabError::Conflict(
                "latest director proposal changed during read".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latest_names_a_current_result_in_its_scope_and_uses_an_index() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE entities(key TEXT PRIMARY KEY, kind TEXT, data_json TEXT, updated_sequence INTEGER)").unwrap();
        install(&c).unwrap();
        for (sql, args, index) in [
            (LATEST, vec!["s", "m"], "PRIMARY KEY"),
            (
                LATEST_SCOPED,
                vec!["s", "m", "i"],
                "director_locators_episode",
            ),
        ] {
            let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let rows: Vec<String> = stmt
                .query_map(rusqlite::params_from_iter(args), |r| r.get(3))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert!(
                rows[0].contains("SEARCH") && rows[0].contains(index),
                "{rows:?}"
            );
        }
        c.execute(
            "INSERT INTO director_locators VALUES ('s','m','i',1,'a','r1')",
            [],
        )
        .unwrap();
        let select = |scope: Option<&str>| Selection {
            session: "s".into(),
            message: "m".into(),
            locator: latest(&c, "s", "m", scope).unwrap().unwrap(),
            scope: scope.map(str::to_owned),
        };
        let session = select(None);
        let investigation = select(Some("i"));
        c.execute(
            "INSERT INTO director_locators VALUES ('s','m','other',2,'b','r2')",
            [],
        )
        .unwrap();
        assert!(matches!(session.recheck(&c), Err(LabError::Conflict(_))));
        assert!(investigation.recheck(&c).is_ok());
        c.execute(
            "INSERT INTO director_locators VALUES ('s','m','i',3,'c','r3')",
            [],
        )
        .unwrap();
        assert!(matches!(
            investigation.recheck(&c),
            Err(LabError::Conflict(_))
        ));
    }
}
impl Store {
    pub fn latest_director_proposal(
        &self,
        session: &str,
        message: &str,
        scope: Option<&str>,
    ) -> Result<super::Snapshot, LabError> {
        lab_core::validate_id(session)?;
        lab_core::validate_id(message)?;
        if let Some(i) = scope {
            lab_core::validate_id(i)?;
        }
        let locator =
            latest(&self.connection, session, message, scope)?.ok_or_else(super::unavailable)?;
        let mut snapshot =
            self.director_proposal(session, &locator.investigation, &locator.batch, 0)?;
        if snapshot.response["observation"]["source"]["message_id"] != message
            || locator.result_key
                != format!(
                    "investigator_tool_result:{}",
                    lab_core::investigator_tools::result_id(&locator.batch, 0)
                )
        {
            return Err(storage(
                "director locator differs from original message or result",
            ));
        }
        snapshot.latest = Some(Selection {
            session: session.into(),
            message: message.into(),
            scope: scope.map(str::to_owned),
            locator,
        });
        Ok(snapshot)
    }
}
