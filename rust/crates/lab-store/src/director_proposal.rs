//! One resolved, optional observation from the director's initial response.
pub(crate) mod index;
use crate::{
    context::{ContextView, ContextViewSnapshot},
    storage, Store,
};
use lab_core::{
    context::ResearchContextData,
    investigator::InvestigatorRequestData,
    investigator_tools::{self as tools, director, ResultData, ToolAction},
    provider, Entity, LabError,
};
use serde_json::{json, Value};

fn unavailable() -> LabError {
    LabError::NotFound("director proposal unavailable".into())
}
fn scoped<T>(read: Result<T, LabError>) -> Result<T, LabError> {
    match read {
        Err(LabError::NotFound(_) | LabError::Conflict(_)) => Err(unavailable()),
        result => result,
    }
}

pub struct Snapshot {
    context: ContextViewSnapshot,
    response: Value,
    latest: Option<index::Selection>,
}
pub struct Verified {
    context: ContextView,
    response: Value,
    latest: Option<index::Selection>,
}

impl Snapshot {
    pub fn read(self) -> Result<Verified, LabError> {
        let context = scoped(self.context.read())?;
        Ok(Verified {
            context,
            response: self.response,
            latest: self.latest,
        })
    }
}
impl Verified {
    pub fn finish(self, store: &Store) -> Result<Value, LabError> {
        if self.response["generation"] != store.info()?.generation {
            return Err(unavailable());
        }
        scoped(self.context.recheck(store))?;
        if let Some(selection) = &self.latest {
            selection.recheck(&store.connection)?;
        }
        Ok(self.response)
    }
}

impl Store {
    // The copied observation is authoritative only as part of its accepted tool event.
    fn director_tool_original(
        &self,
        row: &Entity,
        kind: &str,
        payload: &Value,
    ) -> Result<(), LabError> {
        let (raw,head): (String,String) = self.connection.query_row(
            "SELECT e.event_json,e.head FROM entities s JOIN events e ON e.sequence=s.updated_sequence WHERE s.key=?1",
            [&row.key],|r|Ok((r.get(0)?,r.get(1)?))).map_err(storage)?;
        let event: crate::Event = serde_json::from_str(&raw).map_err(storage)?;
        if row.version != 1
            || crate::event_hash(raw.as_bytes()) != head
            || event.command.command_type != kind
            || &event.command.payload != payload
            || !event.writes.contains(row)
        {
            return Err(storage("director record differs from its original event"));
        }
        Ok(())
    }
    pub fn director_proposal(
        &self,
        session: &str,
        investigation: &str,
        batch_id: &str,
        index: u32,
    ) -> Result<Snapshot, LabError> {
        lab_core::validate_id(batch_id)?;
        let info = scoped(self.progress_scope(session, investigation))?;
        let reader = crate::SqlReader(&self.connection);
        let (batch_row, batch) = scoped(tools::batch(&reader, batch_id))?;
        if !director::selected(&batch.policy)
            || batch.turn_index != 0
            || batch.calls.len() != 1
            || index != 0
        {
            return Err(unavailable());
        }
        let call = &batch.calls[0];
        let ToolAction::ProposeMessageTopic { observation: o } = &call.action else {
            return Err(unavailable());
        };
        if o.human_session_id != session || o.investigation_id != investigation {
            return Err(unavailable());
        }
        let result_id = tools::result_id(batch_id, index);
        let result_row = self
            .entity(&format!("investigator_tool_result:{result_id}"))?
            .ok_or_else(unavailable)?;
        let result: ResultData =
            serde_json::from_value(result_row.data.clone()).map_err(storage)?;
        if result.status != "completed" {
            return Err(unavailable());
        }
        let context =
            scoped(self.episode_context(&info.generation, session, investigation, &o.context_id))?;

        self.director_tool_original(&batch_row,"investigator.tools_open",&json!({
            "investigator_id":batch.investigator_id, "source_collection_id":batch.source_collection_id}))?;
        self.director_tool_original(
            &result_row,
            "investigator.tool_resolve",
            &json!({"batch_id":batch_id,"call_index":index}),
        )?;
        let (_, collection) = scoped(provider::collection(&reader, &batch.source_collection_id))?;
        let b = &collection.binding;
        let owner_row = self
            .entity(&format!("investigator_request:{}", b.execution_id))?
            .ok_or_else(|| storage("director request owner missing"))?;
        let owner: InvestigatorRequestData =
            serde_json::from_value(owner_row.data).map_err(storage)?;
        let context_row = self
            .entity(&format!("research_context:{}", o.context_id))?
            .ok_or_else(unavailable)?;
        let c: ResearchContextData = serde_json::from_value(context_row.data).map_err(storage)?;
        let (sha, bytes, insertion, _) = scoped(crate::message_topic::source(
            &self.connection,
            session,
            &o.source.message_id,
        ))?;
        if call.name != director::TOOL
            || !lab_core::message_topic::valid_label(&o.label)
            || o.visible_text_bytes == 0
            || tools::batch_id(&collection.collection_id) != batch_id
            || result.result_id != result_id
            || result.batch_id != batch_id
            || result.call_index != index
            || result.schema_version != 1
            || b.authority_generation != info.generation
            || b.investigator_id != batch.investigator_id
            || b.execution_id != batch.source_execution_id
            || b.attempt_id != o.attempt_id
            || b.route != o.route
            || b.model != o.model
            || b.outcome != provider::ProviderOutcome::Completed
            || b.observed_tool_call_count != 1
            || !b.artifacts.iter().any(|a| {
                a.slot == "normalized_report" && a.artifact_sha256 == batch.source_normalized_sha256
            })
            || owner_row.version != 1
            || owner.turn_index != 0
            || owner.investigator_id != batch.investigator_id
            || owner.human_session_id != session
            || owner.investigation_id != investigation
            || owner.route != b.route
            || owner.model != b.model
            || owner.context_id != o.context_id
            || owner.context_version != context_row.version
            || owner.attempt_id != b.attempt_id
            || owner.execution_id != b.execution_id
            || owner.request_sha256 != b.request_sha256
            || b.request_sha256 != batch.source_request_sha256
            || b.request_sha256 != c.request_sha256
            || owner.context_manifest_sha256 != c.manifest_sha256
            || c.manifest_sha256 != o.manifest_sha256
            || c.policy.tool_policy.as_ref() != Some(&batch.policy)
            || !c.bindings.messages.contains(&o.source)
            || o.source.version != 1
            || o.source.insertion_session_version != insertion
            || o.source.source_bytes != bytes as u64
            || o.source.sha256 != sha
        {
            return Err(storage(
                "director proposal and original response attribution disagree",
            ));
        }
        lab_core::validate_digest(&o.visible_text_sha256).map_err(storage)?;
        Ok(Snapshot {
            context,
            latest: None,
            response: json!({"schema":"director-proposal/1","generation":info.generation,
            "session_id":session,"investigation_id":investigation,"investigator_id":batch.investigator_id,
            "batch_id":batch_id,"call_index":index,"call_id":call.call_id,"collection_id":collection.collection_id,
            "execution_id":b.execution_id,"result_id":result_id,"issuer_live_qualified":batch.live_qualified,"observation":o}),
        })
    }
}
