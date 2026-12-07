//! Scoped current-state progress. The TEMP index is disposable acceleration,
//! never authority: startup builds it after verification, the sole writer
//! maintains it in the canonical transaction, and reads rejoin typed records.
//! No normal read repairs, replays history, reads artifact bodies or sends work.
use crate::{read_entity, read_info, storage, unsigned, SqlReader, Store};
use lab_core::{execution as ex, investigator as inv, Entity, LabError};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const EXECUTION_LIMIT: usize = 32;
pub const QUEUE_LIMIT: usize = 64;

fn current_queue_command_id(connection: &Connection, key: &str) -> Result<String, LabError> {
    connection.query_row(
        "SELECT e.command_id FROM entities q JOIN events e ON e.sequence=q.updated_sequence WHERE q.key=?1",
        [key], |row| row.get(0),
    ).map_err(storage)
}

/// The local return command has no physical worker evidence. The original consume at
/// queue version three identifies a supervised turn regardless of the proposed result.
pub(crate) fn check_local_order_return(connection: &Connection, item: &str) -> Result<(), LabError> {
    let key = format!("queue:{item}");
    let Some(queue) = read_entity(connection, &key)? else { return Ok(()); };
    if queue.kind == "queue" && queue.version == 3 && queue.data["status"] == "consumed"
        && queue.data["operation"] == "local_order_visit_v1" {
        let pinned = lab_core::canonical_record_bytes(&json!(["catechism-supervised-order-claim/1", item]))?;
        let digest = sagrada_lab::sha256(&pinned);
        let supervised = format!("order-consume-{}", &digest[..32]);
        if current_queue_command_id(connection, &key)? == supervised {
            return Err(LabError::Conflict("supervised ORDER turn requires verified physical collection".into()));
        }
    }
    Ok(())
}

pub const LIMITATIONS: [&str; 5] = [
    "execution_pages_are_scoped_current_state",
    "unassociated_imported_and_administrative_obligations_not_projected",
    "artifact_bytes_not_reverified",
    "human_delivery_not_projected",
    "scientific_reviews_and_completion_not_projected",
];

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub generation: String,
    pub head: String,
    pub after_execution_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct IndexRow {
    kind: String,
    key: String,
    investigation: String,
    priority: i64,
    sort_sequence: i64,
    version: u64,
}

fn require(value: bool) -> Result<(), LabError> {
    if value {
        Ok(())
    } else {
        Err(storage("episode progress binding differs"))
    }
}

fn open(execution: &ex::ExecutionData) -> Result<bool, LabError> {
    let totals = lab_accounting::execution_totals(&execution.ledger).map_err(storage)?;
    Ok(!execution.ledger.status().is_terminal()
        || execution.ledger.needs_reconciliation()
        || execution.hard_conflict
        || totals.effective_hold_nano_usd.get() != 0
        || execution
            .ledger
            .attempts()
            .iter()
            .any(|attempt| !attempt.settled()))
}

fn index_row(entity: &Entity, sequence: u64) -> Result<Option<IndexRow>, LabError> {
    let (investigation, is_open) = match entity.kind.as_str() {
        "execution" => {
            let data: ex::ExecutionData =
                serde_json::from_value(entity.data.clone()).map_err(storage)?;
            require(entity.key == format!("execution:{}", data.execution_id))?;
            if data.admin_registry.is_some() || data.provisioning.is_some() {
                return Ok(None);
            }
            (data.scientific_owner()?.to_owned(), open(&data)?)
        }
        "queue" => {
            let id = crate::field(entity, "item_id")?;
            let status = crate::field(entity, "status")?;
            require(
                entity.key == format!("queue:{id}")
                    && matches!(
                        status,
                        "queued" | "prepared" | "consumed" | "returned" | "held" | "rejected"
                    ),
            )?;
            (
                crate::field(entity, "investigation_id")?.to_owned(),
                !matches!(status, "returned" | "rejected"),
            )
        }
        _ => return Ok(None),
    };
    lab_core::validate_id(&investigation)?;
    require(sequence > 0 && entity.version > 0)?;
    Ok(Some(IndexRow {
        kind: entity.kind.clone(),
        key: entity.key.clone(),
        investigation,
        priority: i64::from(!is_open),
        sort_sequence: -crate::integer(sequence)?,
        version: entity.version,
    }))
}

/// Called only by create/open, never from a read endpoint.
pub(crate) fn install_index(connection: &Connection) -> Result<(), LabError> {
    connection
        .pragma_update(None, "temp_store", "MEMORY")
        .map_err(storage)?;
    connection.execute_batch("CREATE TEMP TABLE episode_work_current (
        kind TEXT NOT NULL, key TEXT PRIMARY KEY, investigation TEXT NOT NULL,
        priority INTEGER NOT NULL CHECK(priority IN (0,1)), sort_sequence INTEGER NOT NULL CHECK(sort_sequence<0),
        version INTEGER NOT NULL CHECK(version>0));
        CREATE INDEX temp.episode_work_scope ON episode_work_current(kind,investigation,priority,sort_sequence,key);
        CREATE TEMP TABLE episode_progress_tip(singleton INTEGER PRIMARY KEY CHECK(singleton=1), head TEXT NOT NULL);")
        .map_err(storage)?;
    for row in authoritative_rows(connection)? {
        write_row(connection, &row)?;
    }
    crate::session_investigations::install_index(connection)?;
    crate::session_message_history::install_index(connection)?;
    crate::episode_contexts::install_index(connection)?;
    connection
        .execute(
            "INSERT INTO temp.episode_progress_tip VALUES(1,?1)",
            [read_info(connection)?.head],
        )
        .map_err(storage)?;
    Ok(())
}

fn authoritative_rows(connection: &Connection) -> Result<Vec<IndexRow>, LabError> {
    // Full current-state traversal is restricted to startup/explicit verify.
    let mut statement = connection.prepare("SELECT key,kind,version,data_json,updated_sequence FROM entities WHERE kind IN ('execution','queue')").map_err(storage)?;
    let rows = statement
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                unsigned(r, 2)?,
                r.get::<_, String>(3)?,
                unsigned(r, 4)?,
            ))
        })
        .map_err(storage)?;
    let mut result = Vec::new();
    for row in rows {
        let (key, kind, version, raw, sequence) = row.map_err(storage)?;
        let entity = Entity {
            key,
            kind,
            version,
            data: lab_core::decode_record_json(raw.as_bytes())?,
        };
        if let Some(row) = index_row(&entity, sequence)? {
            result.push(row);
        }
    }
    result.sort();
    Ok(result)
}

fn write_row(connection: &Connection, row: &IndexRow) -> Result<(), LabError> {
    connection.execute("INSERT INTO temp.episode_work_current(kind,key,investigation,priority,sort_sequence,version)
        VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(key) DO UPDATE SET kind=excluded.kind,investigation=excluded.investigation,
        priority=excluded.priority,sort_sequence=excluded.sort_sequence,version=excluded.version",
        params![row.kind,row.key,row.investigation,row.priority,row.sort_sequence,crate::integer(row.version)?]).map_err(storage)?;
    Ok(())
}

pub(crate) fn project_index(
    connection: &Connection,
    entity: &Entity,
    sequence: u64,
) -> Result<(), LabError> {
    if !matches!(entity.kind.as_str(), "execution" | "queue") {
        return Ok(());
    }
    match index_row(entity, sequence)? {
        Some(row) => write_row(connection, &row),
        None => {
            connection
                .execute(
                    "DELETE FROM temp.episode_work_current WHERE key=?1",
                    [&entity.key],
                )
                .map_err(storage)?;
            Ok(())
        }
    }
}

pub(crate) fn advance_index(connection: &Connection, head: &str) -> Result<(), LabError> {
    require(
        connection
            .execute(
                "UPDATE temp.episode_progress_tip SET head=?1 WHERE singleton=1",
                [head],
            )
            .map_err(storage)?
            == 1,
    )
}

pub(crate) fn verify_index(connection: &Connection) -> Result<(), LabError> {
    let mut statement = connection.prepare("SELECT kind,key,investigation,priority,sort_sequence,version FROM temp.episode_work_current").map_err(storage)?;
    let mut actual = statement
        .query_map([], |r| {
            Ok(IndexRow {
                kind: r.get(0)?,
                key: r.get(1)?,
                investigation: r.get(2)?,
                priority: r.get(3)?,
                sort_sequence: r.get(4)?,
                version: unsigned(r, 5)?,
            })
        })
        .map_err(storage)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage)?;
    actual.sort();
    require(actual == authoritative_rows(connection)?)?;
    crate::session_investigations::verify_index(connection)?;
    crate::session_message_history::verify_index(connection)?;
    crate::episode_contexts::verify_index(connection)?;
    check_tip(connection, &read_info(connection)?.head)
}

pub(crate) fn check_tip(connection: &Connection, head: &str) -> Result<(), LabError> {
    let tip: String = connection
        .query_row(
            "SELECT head FROM temp.episode_progress_tip WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .map_err(storage)?;
    require(tip == head)
}

const PAGE_SQL: &str = "SELECT w.kind,w.key,w.investigation,w.priority,w.sort_sequence,w.version,e.updated_sequence
    FROM temp.episode_work_current w INDEXED BY episode_work_scope LEFT JOIN entities e ON e.key=w.key
    WHERE w.kind=?1 AND w.investigation=?2 AND (w.priority,w.sort_sequence,w.key)>(?3,?4,?5)
    ORDER BY w.priority,w.sort_sequence,w.key LIMIT ?6";

const EXACT_SQL: &str = "SELECT w.kind,w.key,w.investigation,w.priority,w.sort_sequence,w.version,e.updated_sequence
    FROM temp.episode_work_current w LEFT JOIN entities e ON e.key=w.key
    WHERE w.key=?1 AND w.kind='execution' AND w.investigation=?2";

fn indexed_work(r: &rusqlite::Row<'_>) -> rusqlite::Result<(IndexRow, u64)> {
    Ok((IndexRow {
        kind: r.get(0)?,
        key: r.get(1)?,
        investigation: r.get(2)?,
        priority: r.get(3)?,
        sort_sequence: r.get(4)?,
        version: unsigned(r, 5)?,
    }, unsigned(r, 6)?))
}

fn verify_work_row(connection: &Connection, row: &IndexRow, sequence: u64) -> Result<(), LabError> {
    let entity = read_entity(connection, &row.key)?
        .ok_or_else(|| storage("episode progress entity absent"))?;
    require(index_row(&entity, sequence)?.as_ref() == Some(row))
}

fn page(
    connection: &Connection,
    kind: &str,
    investigation: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<(Vec<IndexRow>, bool), LabError> {
    let start: (i64, i64, String) = if let Some(id) = after {
        connection.query_row("SELECT priority,sort_sequence,key FROM temp.episode_work_current WHERE key=?1 AND kind=?2 AND investigation=?3",
            params![format!("{kind}:{id}"),kind,investigation], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(storage)?
            .ok_or_else(|| LabError::Conflict("episode progress cursor is outside this investigation".into()))?
    } else {
        (-1, 0, String::new())
    };
    let mut statement = connection.prepare(PAGE_SQL).map_err(storage)?;
    let rows = statement
        .query_map(
            params![
                kind,
                investigation,
                start.0,
                start.1,
                start.2,
                (limit + 1) as i64
            ],
            indexed_work,
        )
        .map_err(storage)?;
    let mut result = Vec::new();
    let mut more = false;
    for row in rows {
        let (row, sequence) = row.map_err(storage)?;
        // LIMIT+1 is a sentinel only. Never deserialize an unreturned body's private data.
        if result.len() == limit {
            more = true;
            break;
        }
        verify_work_row(connection, &row, sequence)?;
        result.push(row);
    }
    Ok((result, more))
}

fn recipient(
    reader: &SqlReader<'_>,
    session: &str,
    investigation: &str,
    execution: &ex::ExecutionData,
) -> Result<(Value, Option<inv::InvestigatorRequestData>), LabError> {
    use lab_core::StateReader;
    if let Some(entity) =
        reader.entity(&format!("investigator_request:{}", execution.execution_id))?
    {
        let r: inv::InvestigatorRequestData =
            serde_json::from_value(entity.data).map_err(storage)?;
        require(
            entity.kind == "investigator_request"
                && entity.version == 1
                && r.execution_id == execution.execution_id
                && r.investigation_id == investigation
                && r.human_session_id == session
                && r.specification_sha256 == execution.specification_sha256
                && r.instrument_sha256 == execution.instrument_sha256
                && r.request_sha256 == execution.request_sha256
                && execution
                    .ledger
                    .attempts()
                    .iter()
                    .any(|a| a.id() == r.attempt_id),
        )?;
        lab_core::validate_id(&r.investigator_id)?;
        return Ok((
            json!({"kind":"investigator_request","investigator_id":r.investigator_id,"human_delivery":"not_projected"}),
            Some(r),
        ));
    }
    if reader
        .entity(&format!("experiment_recipient:{}", execution.execution_id))?
        .is_some()
    {
        let (_, r) = lab_core::experiments::recipient(reader, &execution.execution_id)?;
        require(
            r.investigation_id == investigation
                && r.human_session_id == session
                && r.first_attempt_id == execution.first_attempt_id
                && r.specification_sha256 == execution.specification_sha256
                && r.instrument_sha256 == execution.instrument_sha256
                && r.request_sha256 == execution.request_sha256,
        )?;
        return Ok((
            json!({"kind":"experiment_recipient","investigator_id":r.investigator_id,"human_delivery":"not_projected"}),
            None,
        ));
    }
    Ok((
        json!({"kind":"unbound","human_delivery":"not_projected"}),
        None,
    ))
}

fn collection(
    reader: &SqlReader<'_>,
    execution: &ex::ExecutionData,
    attempt: &ex::AttemptData,
    request: Option<&inv::InvestigatorRequestData>,
    id: &str,
) -> Result<Value, LabError> {
    if execution.resource_class == ex::ResourceClass::Investigator {
        let (entity, data) = lab_core::provider::collection(reader, id)?;
        let b = &data.binding;
        let request = request.ok_or_else(|| storage("provider progress owner missing"))?;
        require(
            b.execution_id == execution.execution_id
                && b.attempt_id == attempt.attempt_id
                && b.investigator_id == request.investigator_id
                && b.specification_sha256 == execution.specification_sha256
                && b.instrument_sha256 == execution.instrument_sha256
                && b.request_sha256 == execution.request_sha256
                && Some(b.consumption_command_id.as_str())
                    == attempt.consumption_command_id.as_deref(),
        )?;
        let origin = match b.transport_profile.as_str() {
            lab_core::provider::TRANSPORT_PROFILE | lab_core::provider::FIXED_TRANSPORT_PROFILE => {
                "fixture"
            }
            lab_core::provider::LIVE_TRANSPORT_PROFILE => "live_provider",
            _ => return Err(storage("episode provider transport unknown")),
        };
        Ok(
            json!({"entity_key":entity.key,"collection_id":id,"outcome":b.outcome,"origin":origin,"verification":"retained_binding"}),
        )
    } else {
        let (entity, data) = ex::owned_collection(reader, id)?;
        let b = &data.binding;
        require(
            b.execution_id == execution.execution_id
                && b.attempt_id == attempt.attempt_id
                && b.specification_sha256 == execution.specification_sha256
                && b.instrument_sha256 == execution.instrument_sha256
                && b.request_sha256 == execution.request_sha256,
        )?;
        let origin = match entity.kind.as_str() {
            "local_collection" => "local",
            "remote_tiny_collection" => "remote",
            _ => return Err(storage("episode collection kind differs")),
        };
        Ok(
            json!({"entity_key":entity.key,"collection_id":id,"outcome":b.outcome,"origin":origin,"verification":"retained_binding"}),
        )
    }
}

/// Diagnose a retained submit call only on the investigator request that produced it.
/// Other admission checks still run when an operator submits the work.
fn pending_training_needs_reply(
    reader: &SqlReader<'_>,
    owner: &inv::InvestigatorSessionData,
    request: &inv::InvestigatorRequestData,
) -> Result<bool, LabError> {
    use lab_core::{experiments, investigator_tools as tools, StateReader};
    let Some(batch_id) = &owner.active_tool_batch_id else { return Ok(false) };
    if owner.consumed_responses < owner.allowance
        || owner.request_sha256 != request.request_sha256
        || owner.request_turn_index != request.turn_index
        || owner.response_state != Some(inv::ProviderResponseState::ResponseCollected)
        || owner.pending_request.is_some()
        || owner.prepared_turn_id.is_some()
    {
        return Ok(false);
    }
    let (_, batch) = tools::batch(reader, batch_id)?;
    if batch.investigator_id != request.investigator_id
        || batch.source_execution_id != request.execution_id
        || batch.source_request_sha256 != request.request_sha256
        || batch.turn_index != request.turn_index
        || owner.last_provider_collection_id.as_ref() != Some(&batch.source_collection_id)
    {
        return Ok(false);
    }
    // A revoked context or permit can invalidate the original advertised policy.
    // The rest of the episode remains readable when this notice no longer applies.
    let (policy, bindings) = match tools::advertised_policy(reader, owner) {
        Ok(advertised) => advertised,
        Err(LabError::Conflict(_)) => return Ok(false),
        Err(error) => return Err(error),
    };
    if batch.policy != policy { return Ok(false); }
    for (index, call) in batch.calls.iter().enumerate() {
        let tools::ToolAction::SubmitExperiment { permit_id } = &call.action else { continue };
        let Some(binding) = bindings.iter().find(|b| &b.permit_id == permit_id) else { continue };
        if !policy.experiment_permit_ids.contains(permit_id) { continue; }
        match experiments::check_permit_bindings(reader, &owner.investigation_id, std::slice::from_ref(binding)) {
            Ok(()) => {}
            Err(LabError::Conflict(_)) => continue,
            Err(error) => return Err(error),
        }
        let (_, permit) = experiments::permit(reader, permit_id)?;
        if !permit.output_policy.slots.iter().any(|slot| slot == "training") { continue; }
        let index = index as u32; // typed batch validation limits this to 128 calls
        let result = tools::result_id(batch_id, index);
        let (execution, _) = experiments::execution_ids(batch_id, index, permit_id);
        if reader.entity(&format!("investigator_tool_result:{result}"))?.is_none()
            && reader.entity(&format!("execution:{execution}"))?.is_none()
            && experiments::submission_refusal(reader, &batch, index)?.is_none()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn execution_row(
    connection: &Connection,
    session: &str,
    investigation: &str,
    row: &IndexRow,
) -> Result<Value, LabError> {
    let reader = SqlReader(connection);
    let id = row
        .key
        .strip_prefix("execution:")
        .ok_or_else(|| storage("episode execution key differs"))?;
    let (entity, data) = ex::execution(&reader, id)?;
    require(
        entity.version == row.version
            && data.scientific_owner()? == investigation
            && data.provisioning.is_none()
            && data.admin_registry.is_none(),
    )?;
    let (recipient, request) = recipient(&reader, session, investigation, &data)?;
    // Uncertain provider collections do not terminate an attempt. The current
    // investigator's last observation is considered only for this exact request.
    let mut pending_training = None;
    let observed = if let Some(request) = &request {
        let (_, owner) = inv::session(&reader, &request.investigator_id)?;
        require(owner.investigation_id == investigation && owner.human_session_id == session)?;
        let observed = owner.last_provider_collection_id.as_ref()
            .map(|id| lab_core::provider::collection(&reader, id).map(|(_, c)| (id.clone(), c.binding)))
            .transpose()?;
        let owns_response = observed.as_ref().is_some_and(|(_, binding)| {
            binding.execution_id == request.execution_id && binding.attempt_id == request.attempt_id
                && binding.request_sha256 == request.request_sha256 && binding.investigator_id == owner.investigator_id
                && binding.outcome == lab_core::provider::ProviderOutcome::Completed
        });
        if owns_response && pending_training_needs_reply(&reader, &owner, request)? {
            pending_training = Some(json!({"reason":"investigator_response_allowance_exhausted",
                "consumed_responses":owner.consumed_responses,"allowance":owner.allowance}));
        }
        observed
    } else {
        None
    };
    // This read uses decimal strings for both Money and Total. Their historical
    // entity/receipt serializers intentionally have different wire formats.
    let mut attempts = Vec::new();
    for ledger in data.ledger.attempts() {
        let (_, attempt) = ex::attempt(&reader, ledger.id())?;
        require(attempt.execution_id == id)?;
        let observed_id = observed
            .as_ref()
            .filter(|(_, b)| b.execution_id == id && b.attempt_id == attempt.attempt_id)
            .map(|(id, _)| id);
        let (collection_id, reconciliation) = if attempt.status == ex::AttemptStatus::CancelledUnsent {
            let closure = attempt.collection_id.as_ref().ok_or_else(|| storage("unsent closure is missing"))?;
            (
                None,
                Some(json!({"entity_key":format!("provider_unsent:{closure}"),
                    "outcome":"cancelled_unsent","verification":"retained_binding"})),
            )
        } else {
            (attempt.collection_id.as_ref().or(observed_id), None)
        };
        let collected = collection_id
            .map(|id| collection(&reader, &data, &attempt, request.as_ref(), id))
            .transpose()?;
        let mut progress = json!({"attempt_id":attempt.attempt_id,"status":attempt.status,"settled":ledger.settled(),
            "operating_policy":lab_core::operating_policy::consumed(&reader, &attempt.attempt_id)?,
            "known_cost_nano_usd":ledger.known_cost().map(|amount| amount.get().to_string()),"collection":collected});
        if let Some(reconciliation) = reconciliation {
            progress["reconciliation"] = reconciliation;
        }
        attempts.push(progress);
    }
    let totals = lab_accounting::execution_totals(&data.ledger).map_err(storage)?;
    let mut row = json!({"execution_id":id,"investigation_id":investigation,"version":entity.version,"resource_class":data.resource_class,
        "status":data.ledger.status(),"needs_reconciliation":data.ledger.needs_reconciliation(),"hard_conflict":data.hard_conflict,
        "reservation_nano_usd":data.reservation_nano_usd.get().to_string(),"effective_hold_nano_usd":totals.effective_hold_nano_usd.get().to_string(),
        "settled_spend_nano_usd":data.ledger.settled_spend().get().to_string(),"has_open_obligation":open(&data)?,"attempts":attempts,"recipient":recipient});
    if let Some(diagnostic) = pending_training {
        row["pending_training"] = diagnostic;
    }
    Ok(row)
}

impl Store {
    pub(crate) fn progress_scope(&self, session: &str, investigation: &str) -> Result<crate::StoreInfo, LabError> {
        lab_core::validate_id(session)?;
        lab_core::validate_id(investigation)?;
        let owner = read_entity(&self.connection, &format!("investigation:{investigation}"))?
            .ok_or_else(|| LabError::NotFound("episode unavailable".into()))?;
        if owner.kind != "investigation"
            || owner.data["investigation_id"] != investigation
            || owner.data["session_id"] != session
        {
            return Err(LabError::NotFound("episode unavailable".into()));
        }
        require(read_entity(&self.connection, &format!("session:{session}"))?.is_some())?;
        let info = read_info(&self.connection)?;
        check_tip(&self.connection, &info.head)?;
        Ok(info)
    }

    /// Resolve a committed ORDER consume without depending on a supervisor's local outbox.
    /// Both lookups use primary or unique keys. Only the original command ID and owning
    /// investigation version leave the store.
    pub fn order_consumption(
        &self, session: &str, investigation: &str, item: &str,
    ) -> Result<Value, LabError> {
        let info = self.progress_scope(session, investigation)?;
        lab_core::validate_id(item)?;
        let key = format!("queue:{item}");
        let absent = || LabError::NotFound("ORDER consumption unavailable".into());
        let queue = self.entity(&key)?.ok_or_else(absent)?;
        if queue.kind != "queue" || queue.data["item_id"] != item
            || queue.data["investigation_id"] != investigation
            || queue.data["operation"] != "local_order_visit_v1" {
            return Err(absent());
        }
        let id: String = match (queue.version, queue.data["status"].as_str()) {
            (3, Some("consumed")) => current_queue_command_id(&self.connection, &key)?,
            (4, Some("returned")) => queue.data["result"]["consume_id"].as_str()
                .ok_or_else(|| storage("missing returned ORDER consume"))?.to_owned(),
            _ => return Err(absent()),
        };
        let receipt = self.receipt(&id)?.ok_or_else(|| storage("missing ORDER consume receipt"))?;
        let raw: String = self.connection.query_row(
            "SELECT event_json FROM events WHERE command_id=?1", [&id], |row| row.get(0),
        ).map_err(storage)?;
        let event: crate::Event = serde_json::from_str(&raw).map_err(storage)?;
        let inv_key = format!("investigation:{investigation}");
        let version = event.command.preconditions.get(&inv_key)
            .filter(|version| **version > 0).ok_or_else(|| storage("missing ORDER investigation version"))?;
        let consumed = json!({"entity_key":key,"version":3,"status":"consumed","external_dispatch_authorized":false});
        require(event.sequence == receipt.sequence && event.generation == info.generation
            && crate::event_hash(raw.as_bytes()) == receipt.head
            && event.command.command_id == id && event.command.command_type == "queue.consume"
            && event.command.payload == json!({"item_id":item})
            && event.command.preconditions.get(&key) == Some(&2)
            && event.request_hash == receipt.request_hash && event.outcome == consumed && receipt.outcome == consumed)?;
        if queue.version == 4 {
            require(queue.data["result"]["investigation_version"].as_u64() == Some(*version))?;
        }
        Ok(json!({"schema":"catechism-order-consumption/1","session_id":session,
            "investigation_id":investigation,"item_id":item,"consume_id":id,"investigation_version":version}))
    }

    /// Current public progress for one known scientific execution in this episode.
    pub fn episode_execution_progress(
        &self, session: &str, investigation: &str, execution: &str,
    ) -> Result<Value, LabError> {
        lab_core::validate_id(execution)?;
        let info = self.progress_scope(session, investigation)?;
        let key = format!("execution:{execution}");
        let (row, sequence) = self.connection.query_row(EXACT_SQL, params![key, investigation], indexed_work)
            .optional().map_err(storage)?
            .ok_or_else(|| LabError::NotFound("episode execution unavailable".into()))?;
        verify_work_row(&self.connection, &row, sequence)?;
        let item = execution_row(&self.connection, session, investigation, &row)?;
        Ok(json!({"schema":"episode-execution-progress/1","read_only":true,"generation":info.generation,
            "head":info.head,"session_id":session,"investigation_id":investigation,"execution":item,
            "limitations":LIMITATIONS}))
    }

    pub fn episode_progress(
        &self,
        session: &str,
        investigation: &str,
        cursor: Option<&Cursor>,
    ) -> Result<Value, LabError> {
        let info = self.progress_scope(session, investigation)?;
        if let Some(cursor) = cursor {
            lab_core::validate_id(&cursor.after_execution_id)?;
            if cursor.generation != info.generation || cursor.head != info.head {
                return Err(LabError::Conflict(
                    "episode progress cursor is stale".into(),
                ));
            }
        }
        let after = cursor.map(|c| c.after_execution_id.as_str());
        let (rows, has_more) = page(
            &self.connection,
            "execution",
            investigation,
            after,
            EXECUTION_LIMIT,
        )?;
        let items = rows
            .iter()
            .map(|row| execution_row(&self.connection, session, investigation, row))
            .collect::<Result<Vec<_>, _>>()?;
        let next = if has_more {
            Some(Cursor {
                generation: info.generation.clone(),
                head: info.head.clone(),
                after_execution_id: rows.last().unwrap().key["execution:".len()..].to_owned(),
            })
        } else {
            None
        };
        let (queue, queue_more) =
            page(&self.connection, "queue", investigation, None, QUEUE_LIMIT)?;
        let queue_items=queue.iter().map(|row| {
            let e=read_entity(&self.connection,&row.key)?.ok_or_else(||storage("queue row missing"))?;
            Ok(json!({"item_id":crate::field(&e,"item_id")?,"status":crate::field(&e,"status")?}))
        }).collect::<Result<Vec<Value>,LabError>>()?;
        let paused = read_entity(&self.connection, "lab:control")?
            .map(|e| {
                e.data["paused"]
                    .as_bool()
                    .ok_or_else(|| storage("pause state differs"))
            })
            .transpose()?
            .unwrap_or(false);
        Ok(
            json!({"schema":"episode-progress/1","read_only":true,"generation":info.generation,"head":info.head,
            "session_id":session,"investigation_id":investigation,"lab_paused":paused,
            "executions":{"scope":"current_scientific_executions","coverage":if after.is_none()&&!has_more {"complete"}else{"page"},
                "limit":EXECUTION_LIMIT,"after":after,"has_more":has_more,"next_cursor":next,"items":items},
            "queue":{"coverage":if queue_more {"partial"}else{"complete"},"limit":QUEUE_LIMIT,"items":queue_items},"limitations":LIMITATIONS}),
        )
    }
}

#[cfg(test)]
#[path = "episode_progress_tests.rs"]
mod tests;
