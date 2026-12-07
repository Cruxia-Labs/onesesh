//! Incremental paid Kimi revision/return slots. These supplement the original
//! session, issuer gross ledger and stable request reservations.
use super::*;
use crate::{investigator, investigator_tools as tools};

pub const KIMI_WINDOW: &str = "reserved_paid_kimi_two_call_window_v3";
const CLAIM: &str = "reserved_paid_kimi_window_owner";
const SLOT: &str = "reserved_paid_kimi_window_slot";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KimiWindow {
    pub prepared_request_sha256: String,
    pub first_turn_index: u32,
    pub return_message_id: String,
    pub return_message_sha256: String,
    pub shared_outcome_grant: science::GrantBinding,
}

pub(super) fn validate(d: &EnrollmentDocument, w: &KimiWindow) -> Result<(), LabError> {
    let Selection::KimiSessionProviderV1 { maximum_turns, .. } = &d.selection else {
        return Err(invalid("Kimi renewal requires Kimi session selection"));
    };
    validate_digest(&w.prepared_request_sha256)?;
    validate_id(&w.return_message_id)?;
    validate_digest(&w.return_message_sha256)?;
    validate_digest(&w.shared_outcome_grant.artifact_sha256)?;
    validate_id(&w.shared_outcome_grant.grant_id)?;
    if d.valid_until_unix_seconds
        .checked_sub(d.valid_from_unix_seconds)
        .is_none_or(|n| n == 0 || n > 86400)
        || w.first_turn_index == 0
        || w.first_turn_index
            .checked_add(2)
            .is_none_or(|end| end > *maximum_turns)
        || w.shared_outcome_grant.version == 0
    {
        return Err(invalid(
            "Kimi renewal needs two remaining turns and a versioned grant",
        ));
    }
    Ok(())
}
fn owner_id(who: &str, ctx: &str) -> Result<String, LabError> {
    digest(&json!({"context_id":ctx,"investigator_id":who}))
}
fn slot_id(owner: &str, offset: u32) -> Result<String, LabError> {
    digest(&json!({"owner":owner,"offset":offset}))
}
fn binding(
    r: &impl StateReader,
    d: &EnrollmentDocument,
) -> Result<Option<(String, Option<Entity>)>, LabError> {
    let Selection::KimiSessionProviderV1 {
        investigator_id,
        context_id,
        ..
    } = &d.selection
    else {
        return Ok(None);
    };
    let id = owner_id(investigator_id, context_id)?;
    let seen = read(r, &key(CLAIM, &id))?;
    if let Some(row) = &seen {
        if row.version != 1
            || row.data["window"] != to_value(&d.kimi_window)?
            || row.data["valid_from"]
                .as_u64()
                .is_none_or(|start| d.valid_from_unix_seconds < start)
            || row.data["valid_until"]
                .as_u64()
                .is_none_or(|end| d.valid_until_unix_seconds > end)
        {
            return Err(conflict(
                "Kimi owner already has a different immutable renewal",
            ));
        }
    }
    Ok(Some((id, seen)))
}
fn offset(w: &KimiWindow, index: u32) -> Result<u32, LabError> {
    index
        .checked_sub(w.first_turn_index)
        .filter(|n| *n < 2)
        .ok_or_else(|| conflict("outside the two paid Kimi turns"))
}
fn settled_first(
    r: &impl StateReader,
    owner: &str,
    s: &investigator::InvestigatorSessionData,
    w: &KimiWindow,
    cid: &str,
) -> Result<(), LabError> {
    let first = required(r, &key(SLOT, &slot_id(owner, 0)?))?;
    let (_, collection) = crate::provider::collection(r, cid)?;
    let b = &collection.binding;
    let (_, e) = ex::execution(r, &b.execution_id)?;
    let previous = scope_binding(r, &e.scope_id)?
        .ok_or_else(|| conflict("Kimi first call has no paid scope"))?;
    let (_, enrolled) = enrollment(r, &previous.enrollment_id)?;
    if first.data["enrollment_id"] != previous.enrollment_id
        || enrolled.document.kimi_window.as_ref() != Some(w)
        || b.authority_generation != enrolled.document.generation
        || b.account_reference.as_deref() != Some(enrolled.document.account_reference.as_str())
        || e.scientific_owner()? != s.investigation_id
        || e.specification_sha256 != b.specification_sha256
        || e.instrument_sha256 != b.instrument_sha256
        || first.version != 1
        || first.data["request_sha256"] != w.prepared_request_sha256
        || first.data["execution_id"] != e.execution_id
        || !collection.payload_complete
        || b.outcome != crate::provider::ProviderOutcome::Completed
        || b.observed_tool_call_count != 0
        || b.investigator_id != s.investigator_id
        || b.route != s.route
        || b.model != s.model
        || b.continuation_format != s.continuation_format
        || b.request_sha256 != w.prepared_request_sha256
        || e.request_sha256 != b.request_sha256
        || e.first_collection_id.as_deref() != Some(cid)
        || e.current_attempt_id != b.attempt_id
        || e.first_attempt_id != b.attempt_id
        || e.hard_conflict
        || e.ledger.needs_reconciliation()
        || e.ledger.nominal_reservation().get() != 0
        || !matches!(e.ledger.attempts(),[a] if a.settled() && a.known_cost()==Some(e.ledger.settled_spend()))
    {
        return Err(conflict(
            "Kimi return requires the settled tool-free result of the registered first call",
        ));
    }
    Ok(())
}
pub(super) fn enroll(
    r: &impl StateReader,
    d: &EnrollmentDocument,
) -> Result<Option<Entity>, LabError> {
    let Some((id, seen)) = binding(r, d)? else {
        return Ok(None);
    };
    let Some(w) = &d.kimi_window else {
        return Ok(None);
    };
    let Selection::KimiSessionProviderV1 {
        investigator_id, ..
    } = &d.selection
    else {
        unreachable!()
    };
    let (_, s) = investigator::session(r, investigator_id)?;
    let n = offset(w, s.consumed_responses)?;
    if s.pending_request.is_some()
        || s.response_state != Some(investigator::ProviderResponseState::ResponseCollected)
        || s.allowance
            .checked_sub(w.first_turn_index)
            .is_none_or(|room| room < 2)
        || read(r, &key(SLOT, &slot_id(&id, n)?))?.is_some()
    {
        return Err(conflict(
            "Kimi renewal boundary has already been reserved or is unavailable",
        ));
    }
    if n == 0 {
        owned::check(
            &d.selection,
            r,
            &s.investigation_id,
            &w.prepared_request_sha256,
            true,
        )?;
        let turn =
            tools::private_request_source(r, &s.investigation_id, &w.prepared_request_sha256)?;
        if !turn.grants.contains(&w.shared_outcome_grant) {
            return Err(conflict(
                "registered Kimi revision lacks the shared result grant",
            ));
        }
        let first = owned::request_key(d, &w.prepared_request_sha256)?
            .ok_or_else(|| invalid("missing Kimi request key"))?;
        absent(r, &first)?;
    } else {
        if seen.is_none() {
            return Err(conflict("a Kimi return cannot open a new two-call window"));
        }
        let cid = s
            .last_provider_collection_id
            .as_deref()
            .ok_or_else(|| conflict("missing Kimi first result"))?;
        settled_first(r, &id, &s, w, cid)?;
    }
    Ok(seen
        .is_none()
        .then(|| created(CLAIM, &id, json!({"window":w,"valid_from":d.valid_from_unix_seconds,"valid_until":d.valid_until_unix_seconds}))))
}
/// Called only by the native owner-followup preparation after the composer has
/// verified complete inputs. Ordinary unrelated followups acquire no receipt.
pub(crate) fn registered_return(
    r: &impl StateReader,
    s: &investigator::InvestigatorSessionData,
    p: &tools::PrepareOwnerFollowup,
    turn: &tools::PreparedTurnData,
    message: &Entity,
) -> Result<Option<Value>, LabError> {
    if s.route != "openrouter_inferencenet" {
        return Ok(None);
    }
    let owner = owner_id(&s.investigator_id, &s.context_id)?;
    let Some(claim) = read(r, &key(CLAIM, &owner))? else {
        return Ok(None);
    };
    let w: KimiWindow = serde_json::from_value(claim.data["window"].clone())
        .map_err(|_| corrupt("invalid retained Kimi window"))?;
    let (_, ctx) = investigator::retained_context(r, &s.context_id)?;
    if offset(&w, s.consumed_responses).ok() != Some(1)
        || p.message_id != w.return_message_id
        || p.evidence_grant.is_some()
        || ctx.policy.tool_policy.as_ref() != Some(&p.tool_policy)
        || message.version != 1
        || message.data["session_id"] != s.human_session_id
        || message.data["message_id"] != p.message_id
        || message.data["content"].as_str().is_none_or(|m| {
            format!("{:x}", Sha256::digest(m.as_bytes())) != w.return_message_sha256
        })
        || !turn.grants.contains(&w.shared_outcome_grant)
    {
        return Ok(None);
    }
    settled_first(r, &owner, s, &w, &p.source_collection_id)?;
    Ok(Some(
        json!({"window_sha256":digest(&w)?,"request_sha256":turn.request_sha256,"source_collection_id":turn.source_collection_id}),
    ))
}
pub(super) fn request(
    r: &impl StateReader,
    d: &EnrollmentDocument,
    inv: &str,
    hash: &str,
    new: bool,
) -> Result<(), LabError> {
    let Some((owner, claim)) = binding(r, d)? else {
        return Ok(());
    };
    let Some(w) = &d.kimi_window else {
        return Ok(());
    };
    if claim.is_none() {
        return Err(conflict("Kimi renewal owner claim is missing"));
    }
    let turn = tools::private_request_source(r, inv, hash)?;
    let n = offset(w, turn.turn_index)?;
    if !turn.grants.contains(&w.shared_outcome_grant) {
        return Err(conflict("Kimi result grant changed"));
    }
    if n == 0 && hash != w.prepared_request_sha256 {
        return Err(conflict("different Kimi revision request"));
    }
    if n == 1 {
        let (_, s) = investigator::session(r, &turn.investigator_id)?;
        let cursor = required(r, &key("investigator_followup_cursor", &s.investigator_id))?;
        if hash == w.prepared_request_sha256
            || cursor.data["prepared_turn_id"] != turn.prepared_turn_id
            || cursor.data["message_id"] != w.return_message_id
            || cursor.data["kimi_window_return"]
                != json!({"window_sha256":digest(w)?,"request_sha256":hash,"source_collection_id":turn.source_collection_id})
        {
            return Err(conflict("Kimi turn has no registered return receipt"));
        }
        settled_first(r, &owner, &s, w, &turn.source_collection_id)?;
    }
    let k = key(SLOT, &slot_id(&owner, n)?);
    if new {
        absent(r, &k)?;
    } else {
        let slot = required(r, &k)?;
        let (_, session) = investigator::session(r, &turn.investigator_id)?;
        if slot.version != 1
            || slot.data["request_sha256"] != hash
            || slot.data["enrollment_id"] != digest(d)?
            || slot.data["execution_id"].as_str() != session.pending_request.as_deref()
        {
            return Err(conflict("different Kimi slot reservation"));
        }
    }
    Ok(())
}
pub(super) fn reserve_slot(
    r: &impl StateReader,
    d: &EnrollmentDocument,
    e: &ex::ExecutionData,
) -> Result<Option<Entity>, LabError> {
    let Some(w) = &d.kimi_window else {
        return Ok(None);
    };
    let t = tools::private_request_source(r, e.scientific_owner()?, &e.request_sha256)?;
    let owner = owner_id(
        &t.investigator_id,
        match &d.selection {
            Selection::KimiSessionProviderV1 { context_id, .. } => context_id,
            _ => return Err(invalid("wrong Kimi slot route")),
        },
    )?;
    let n = offset(w, t.turn_index)?;
    let id = slot_id(&owner, n)?;
    absent(r, &key(SLOT, &id))?;
    Ok(Some(created(
        SLOT,
        &id,
        json!({"request_sha256":e.request_sha256,"execution_id":e.execution_id,"enrollment_id":digest(d)?}),
    )))
}
