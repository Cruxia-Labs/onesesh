//! Optional interpretation of one initial owner message alongside the director's visible answer.
//! A selected context compiles one optional tool on either supported provider route.
//! `investigator.tools_open` retains the proposal only when the owned completed reply, visible
//! text and exact initial source occurrence agree. `investigator.tool_resolve` records the
//! result. Its receipt does not establish that another turn or an owner read took place.
//! Later-turn annotations and multi-message revisions require separate provenance support.
//! The observation conveys no execution, focus, confidence or owner-edit authority.
use super::ToolPolicy;
use crate::{context::MessageBinding, message_topic::valid_label, validate_id};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROFILE: &str = "lab_director_message_topic_v1";
pub const TOOL: &str = "propose_message_topic";

pub fn selected(policy: &ToolPolicy) -> bool {
    policy.schema_version == 6
        && policy.profile == PROFILE
        && policy.evidence_grant_ids.is_empty()
        && policy.executions.is_empty()
        && policy.experiment_permit_ids.is_empty()
        && policy.record_ids.is_empty()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub message_id: String,
    pub label: String,
}

pub fn proposal(arguments: &Value) -> Option<Proposal> {
    let value: Proposal = serde_json::from_value(arguments.clone()).ok()?;
    (validate_id(&value.message_id).is_ok() && valid_label(&value.label)).then_some(value)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub label: String,
    pub source: MessageBinding,
    pub human_session_id: String,
    pub investigation_id: String,
    pub context_id: String,
    pub manifest_sha256: String,
    pub route: String,
    pub model: String,
    pub attempt_id: String,
    pub visible_text_sha256: String,
    pub visible_text_bytes: u64,
}
