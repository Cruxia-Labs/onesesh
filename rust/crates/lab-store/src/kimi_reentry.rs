//! Re-entry consumes retained identities and gross reservation history. It never sends a request.
use crate::{storage, SqlReader, Store};
use lab_core::{
    context::ResearchContextData, execution, investigator, provider, reserved_paid as paid,
    LabError,
};
use rusqlite::Connection;
use std::collections::HashSet;

fn require(ok: bool, message: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Conflict(message.into()))
    }
}

struct Terms<'a> {
    owner: &'a str,
    context: &'a str,
    issuer: &'a str,
    opening: &'a str,
    turns: u32,
    issuer_limit: i128,
}

fn terms(d: &paid::EnrollmentDocument) -> Option<Terms<'_>> {
    match &d.selection {
        paid::Selection::KimiSessionProviderV1 {
            investigator_id,
            context_id,
            initial_request_sha256,
            maximum_turns,
            issuer_sha256,
            issuer_aggregate_reservation_nano_usd,
            ..
        } => Some(Terms {
            owner: investigator_id,
            context: context_id,
            issuer: issuer_sha256,
            opening: initial_request_sha256,
            turns: *maximum_turns,
            issuer_limit: issuer_aggregate_reservation_nano_usd.get().into(),
        }),
        _ => None,
    }
}

fn same_owner_contract(prior: &paid::EnrollmentDocument, next: &paid::EnrollmentDocument) -> bool {
    // These are the only facts that may rotate. Recheck account, sender, original
    // opening, terms and route limits against the independently qualified new document.
    let mut expected = prior.clone();
    if prior.kimi_window.is_none() && next.kimi_window.is_some() {
        expected.kimi_window.clone_from(&next.kimi_window);
        expected.schema_version = next.schema_version;
        expected.profile.clone_from(&next.profile);
    }
    expected.activation_id.clone_from(&next.activation_id);
    expected.activation_current_version = next.activation_current_version;
    expected.retained_spent_floor_nano_usd = next.retained_spent_floor_nano_usd;
    expected.retained_hold_floor_nano_usd = next.retained_hold_floor_nano_usd;
    expected.released_authority_nano_usd = next.released_authority_nano_usd;
    expected
        .cost_policy_sha256
        .clone_from(&next.cost_policy_sha256);
    expected.valid_from_unix_seconds = next.valid_from_unix_seconds;
    expected.valid_until_unix_seconds = next.valid_until_unix_seconds;
    if let (paid::Selection::KimiSessionProviderV1 { issuer_sha256, .. }, Some(t)) =
        (&mut expected.selection, terms(next))
    {
        issuer_sha256.clear();
        issuer_sha256.push_str(t.issuer);
    }
    expected == *next
}

fn history(db: &Connection) -> Result<Vec<(paid::EnrollmentDocument, i128)>, LabError> {
    // Scan the immutable paid-enrollment prefix only. Usage is a primary-key point lookup.
    let mut stmt = db.prepare("SELECT e.data_json, u.data_json FROM entities e
        LEFT JOIN entities u ON u.key='reserved_paid_usage:' || json_extract(e.data_json,'$.enrollment_id')
        WHERE e.key >= 'reserved_paid_enrollment:' AND e.key < 'reserved_paid_enrollment;'
        AND json_extract(e.data_json,'$.document.selection.kind') = 'kimi_session_provider_v1'").map_err(storage)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })
        .map_err(storage)?;
    rows.map(|row| {
        let (doc, usage) = row.map_err(storage)?;
        let data: paid::EnrollmentData = serde_json::from_str(&doc).map_err(storage)?;
        let allocated = if let Some(raw) = usage {
            let u: paid::Usage = serde_json::from_str(&raw).map_err(storage)?;
            require(
                u.enrollment_id == data.enrollment_id && u.allocated_nano_usd.get() >= 0,
                "Kimi gross usage identity differs",
            )?;
            u.allocated_nano_usd.get()
        } else {
            0
        };
        Ok((data.document, allocated))
    })
    .collect()
}

fn gross_room(
    d: &paid::EnrollmentDocument,
    rows: &[(paid::EnrollmentDocument, i128)],
    additional: i128,
) -> Result<(), LabError> {
    let Some(current) = terms(d) else {
        return Ok(());
    };
    let mut owners = HashSet::from([current.owner]);
    let mut issuers = HashSet::from([current.issuer]);
    // Connect retired issuer digests through their unchanged investigator, and peers through issuers.
    loop {
        let count = owners.len() + issuers.len();
        for (doc, _) in rows {
            if let Some(t) = terms(doc) {
                if owners.contains(t.owner) || issuers.contains(t.issuer) {
                    owners.insert(t.owner);
                    issuers.insert(t.issuer);
                }
            }
        }
        if count == owners.len() + issuers.len() {
            break;
        }
    }
    let mut owner_total = additional;
    let mut shared_total = additional;
    let mut ceiling = current.issuer_limit;
    for (doc, gross) in rows {
        let Some(t) = terms(doc) else { continue };
        if !issuers.contains(t.issuer) {
            continue;
        }
        require(*gross >= 0, "negative Kimi gross allocation")?;
        ceiling = ceiling.min(t.issuer_limit);
        shared_total = shared_total
            .checked_add(*gross)
            .ok_or_else(|| storage("Kimi issuer total overflow"))?;
        if t.owner == current.owner {
            require(
                same_owner_contract(doc, d),
                "Kimi original investigator contract changed",
            )?;
            owner_total = owner_total
                .checked_add(*gross)
                .ok_or_else(|| storage("Kimi owner total overflow"))?;
        }
    }
    require(
        additional >= 0
            && owner_total <= d.aggregate_reservation_nano_usd.get().into()
            && shared_total <= ceiling,
        "Kimi paid lineage has insufficient unallocated gross allowance",
    )
}

impl Store {
    pub(crate) fn check_kimi_reservation(&self, scope_id: &str) -> Result<(), LabError> {
        let reader = SqlReader(&self.connection);
        let Some(scope) = paid::scope_binding(&reader, scope_id)? else {
            return Ok(());
        };
        let (_, enrollment) = paid::enrollment(&reader, &scope.enrollment_id)?;
        let d = &enrollment.document;
        if terms(d).is_some() {
            gross_room(
                d,
                &history(&self.connection)?,
                d.maximum_reservation_nano_usd.get().into(),
            )?;
        }
        Ok(())
    }

    pub(crate) fn kimi_enrollment_anchor(
        &self,
        d: &paid::EnrollmentDocument,
    ) -> Result<Option<(ResearchContextData, Option<paid::EnrollmentData>)>, LabError> {
        let Some(t) = terms(d) else { return Ok(None) };
        let reader = SqlReader(&self.connection);
        let (_, s) = investigator::session(&reader, t.owner)?;
        let (ce, c) = investigator::retained_context(&reader, t.context)?;
        investigator::session_context(&s, &ce, &c)?;
        let rows = history(&self.connection)?;
        gross_room(d, &rows, d.maximum_reservation_nano_usd.get().into())?;
        if s.consumed_responses == 0 {
            paid::check_owned_provider_current(
                &d.selection,
                &reader,
                &s.investigation_id,
                t.opening,
                true,
            )?;
            return Ok(Some((c, None)));
        }
        require(
            c.request_sha256 == t.opening
                && s.context_id == t.context
                && s.investigator_id == t.owner
                && s.route == "openrouter_inferencenet"
                && c.policy
                    .request_profile
                    .is_some_and(|p| p.is_kimi_session())
                && s.allowance <= t.turns
                && s.consumed_responses < s.allowance
                && s.pending_request.is_none()
                && s.prepared_turn_id.is_none()
                && s.active_tool_batch_id.is_none()
                && s.response_state == Some(investigator::ProviderResponseState::ResponseCollected),
            "Kimi re-entry requires the original session at a clean unprepared response boundary",
        )?;
        require(s.prepared_turn_id.is_none() || d.kimi_window.is_some(),
            "prepared Kimi renewal requires the registered two-call window")?;
        let prior = self.kimi_settled_response(d, &s)?;
        Ok(Some((c, Some(prior))))
    }

    fn kimi_settled_response(
        &self,
        d: &paid::EnrollmentDocument,
        s: &investigator::InvestigatorSessionData,
    ) -> Result<paid::EnrollmentData, LabError> {
        let t = terms(d).ok_or_else(|| storage("paid Kimi enrollment required"))?;
        let reader = SqlReader(&self.connection);
        let cid = s
            .last_provider_collection_id
            .as_deref()
            .ok_or_else(|| storage("Kimi prior collection missing"))?;
        let (_, collection) = provider::collection(&reader, cid)?;
        let b = &collection.binding;
        require(
            collection.payload_complete
                && b.outcome == provider::ProviderOutcome::Completed
                && b.observed_tool_call_count == 0
                && b.authority_generation == d.generation
                && b.transport_profile == provider::LIVE_TRANSPORT_PROFILE
                && matches!(&d.selection, paid::Selection::KimiSessionProviderV1 { adapter_release_sha256, .. } if *adapter_release_sha256 == b.adapter_release_sha256)
                && b.investigator_id == t.owner
                && b.request_sha256 == s.request_sha256
                && b.route == s.route
                && b.model == s.model
                && b.continuation_format == s.continuation_format
                && b.account_reference.as_deref() == Some(d.account_reference.as_str()),
            "Kimi prior collection or compatible private response changed",
        )?;
        require(
            !crate::investigator_tools::collection_object(
                &collection,
                "continuation",
                &self.private_artifacts,
            )?
            .is_empty(),
            "Kimi retained continuation is empty",
        )?;
        let (_, e) = execution::execution(&reader, &b.execution_id)?;
        let prior = paid::scope_binding(&reader, &e.scope_id)?
            .ok_or_else(|| storage("Kimi predecessor paid scope missing"))?;
        let (_, old) = paid::enrollment(&reader, &prior.enrollment_id)?;
        require(
            same_owner_contract(&old.document, d)
                && e.first_collection_id.as_deref() == Some(cid)
                && e.reservation_nano_usd == old.document.maximum_reservation_nano_usd
                && e.current_attempt_id == b.attempt_id
                && e.first_attempt_id == b.attempt_id
                && e.scientific_owner()? == s.investigation_id,
            "Kimi prior paid owner or execution identity changed",
        )?;
        require(
            !e.hard_conflict
                && !e.ledger.needs_reconciliation()
                && e.ledger.nominal_reservation().get() == 0
                && matches!(e.ledger.attempts(), [only] if only.settled()
                && only.known_cost() == Some(e.ledger.settled_spend())),
            "Kimi previous attempt has outstanding money or an uncertain effect",
        )?;
        // A submission can already hold a reservation before its request was bound.
        crate::kimi_issuer::serial::check_open_reservations(
            &self.connection,
            &self.artifacts,
            &d.account_reference,
        )?;
        crate::kimi_issuer::serial::check_previous(
            &self.connection,
            &self.artifacts,
            &d.account_reference,
            None,
        )?;
        Ok(old)
    }
}

// These read-only test entry points never run in a default production build.
#[cfg(feature = "activation-test-fixtures")]
impl Store {
    pub fn fixture_kimi_reentry(&self, d: &paid::EnrollmentDocument) -> Result<(), LabError> {
        require(
            self.kimi_enrollment_anchor(d)?.is_some(),
            "fixture expected Kimi anchor",
        )
    }

    pub fn fixture_kimi_settled_response(
        &self,
        d: &paid::EnrollmentDocument,
    ) -> Result<(), LabError> {
        let owner = terms(d).ok_or_else(|| storage("Kimi expected"))?.owner;
        let (_, session) = investigator::session(&SqlReader(&self.connection), owner)?;
        self.kimi_settled_response(d, &session).map(|_| ())
    }

    pub fn fixture_kimi_gross_room(&self, d: &paid::EnrollmentDocument) -> Result<(), LabError> {
        gross_room(
            d,
            &history(&self.connection)?,
            d.maximum_reservation_nano_usd.get().into(),
        )
    }
}
