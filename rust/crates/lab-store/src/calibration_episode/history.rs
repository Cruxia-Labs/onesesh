//! Present the previous gate with state at its own completed boundary. The
//! private memory database is discarded immediately after that gate returns.
use crate::{
    encoded, event_hash, genesis, integer, project, read_entity, read_receipt, storage, Event,
    StoreInfo, SCHEMA,
};
use lab_core::{request_hash, LabError};
use rusqlite::{params, Connection};

pub(crate) fn prefix(source: &Connection, cut: &StoreInfo) -> Result<Connection, LabError> {
    let mut db = Connection::open_in_memory().map_err(storage)?;
    db.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA foreign_keys=ON;")
        .map_err(storage)?;
    db.execute_batch(SCHEMA).map_err(storage)?;
    let tx = db.transaction().map_err(storage)?;
    let mut head = genesis(&cut.generation)?;
    let mut seq = 0u64;
    let mut stmt = source
        .prepare(
            "SELECT sequence,command_id,request_hash,previous_head,event_json,head
        FROM events WHERE sequence<=?1 ORDER BY sequence",
        )
        .map_err(storage)?;
    let mut rows = stmt.query([integer(cut.sequence)?]).map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        let n: i64 = row.get(0).map_err(storage)?;
        let id: String = row.get(1).map_err(storage)?;
        let hash: String = row.get(2).map_err(storage)?;
        let prev: String = row.get(3).map_err(storage)?;
        let raw: String = row.get(4).map_err(storage)?;
        let next: String = row.get(5).map_err(storage)?;
        let e: Event = serde_json::from_str(&raw).map_err(storage)?;
        let receipt =
            read_receipt(source, &id)?.ok_or_else(|| storage("missing original prefix receipt"))?;
        seq += 1;
        super::require(
            n == integer(seq)?
                && e.sequence == seq
                && e.schema_version == cut.schema_version
                && e.generation == cut.generation
                && e.previous_head == head
                && prev == head
                && event_hash(raw.as_bytes()) == next
                && e.command.command_id == id
                && request_hash(&e.command)? == hash
                && e.request_hash == hash
                && receipt.command_id == id
                && receipt.sequence == seq
                && receipt.request_hash == hash
                && receipt.head == next
                && receipt.outcome == e.outcome,
        )?;
        tx.execute("INSERT INTO events(sequence,command_id,request_hash,previous_head,event_json,head) VALUES(?1,?2,?3,?4,?5,?6)",
                   params![n,id,hash,prev,raw,next]).map_err(storage)?;
        tx.execute("INSERT INTO command_receipts(command_id,request_hash,sequence,head,outcome_json) VALUES(?1,?2,?3,?4,?5)",
                   params![id,hash,n,next,encoded(&receipt.outcome)?]).map_err(storage)?;
        for entity in &e.writes {
            let prior = read_entity(&tx, &entity.key)?;
            super::require(entity.version == prior.map_or(0, |p| p.version) + 1)?;
            tx.execute("INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,?2,?3,?4,?5)
                ON CONFLICT(key) DO UPDATE SET kind=excluded.kind,version=excluded.version,data_json=excluded.data_json,updated_sequence=excluded.updated_sequence",
                params![entity.key,entity.kind,integer(entity.version)?,encoded(&entity.data)?,n]).map_err(storage)?;
            project(&tx, entity, seq)?;
        }
        head = next;
    }
    super::require(seq == cut.sequence && head == cut.head)?;
    tx.execute("INSERT INTO store_meta(singleton,schema_version,generation,sequence,head) VALUES(1,?1,?2,?3,?4)",
               params![cut.schema_version,cut.generation,integer(seq)?,head]).map_err(storage)?;
    tx.commit().map_err(storage)?;
    db.execute_batch("PRAGMA query_only=ON;").map_err(storage)?;
    Ok(db)
}
