//! The serial policy bounds one ordinarily metered inference. Every new send
//! checks the dedicated credential's remaining usage against settled receipts.
use super::*;

pub(super) const PROFILE: &str = "fixed_openrouter_kimi_serial_prescreen_v1";
pub(crate) const PROOF: &str = "qualified_openrouter_kimi_serial_enrollment_v1";
pub(super) const REVIEW_PATH: &str =
    "/etc/research-lab/kimi-cost-issuer-v1/serial-prescreen-review-v1.json";

pub(crate) const ORDERED_PROOF: &str = "qualified_openrouter_kimi_serial_enrollment_v2";

#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LedgerAnchor {
    pub(crate) generation: String,
    pub(crate) sequence: u64,
    pub(crate) head: String,
}

impl LedgerAnchor {
    pub(crate) fn validate(&self)->Result<(),LabError> {
        lab_core::validate_id(&self.generation)?;
        lab_core::validate_digest(&self.head)?;
        need(self.sequence>0 && self.sequence<=i64::MAX as u64,"invalid Kimi acquisition sequence")
    }
}

/// An acquisition is useful across unrelated commits. Every accepted settlement
/// on this route/account must precede the pre-GET observation, including $0.
fn check_meter_order(db:&rusqlite::Connection, account:&str, anchor:&LedgerAnchor)->Result<(),LabError>{
    anchor.validate()?;
    let sequence=i64::try_from(anchor.sequence).map_err(storage)?;
    let info=crate::read_info(db)?;
    need(info.generation==anchor.generation && anchor.sequence<=info.sequence,"Kimi observation belongs to a different ledger or future head")?;
    let matches:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM events WHERE sequence=?1 AND head=?2)",
        rusqlite::params![sequence,anchor.head],|r|r.get(0)).map_err(storage)?;
    need(matches,"Kimi acquisition head is absent from this chain")?;
    let changed:bool=db.query_row("SELECT EXISTS(
        SELECT 1 FROM events AS e JOIN entities AS b
        ON b.key='provider_billing:' || json_extract(e.event_json,'$.command.payload.billing_id')
        WHERE e.sequence>?1 AND json_extract(e.event_json,'$.command.type')='execution.settle_provider'
        AND json_extract(b.data_json,'$.evidence.binding.account_reference')=?2
        AND json_extract(b.data_json,'$.evidence.binding.route')=?3)",
        rusqlite::params![sequence,account,ROUTE],|r|r.get(0)).map_err(storage)?;
    need(!changed,"Kimi account observation predates previous settlement; refresh the key reading")
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Review {
    profile: String,
    terms_sha256: String,
    pub(super) account_evidence_sha256: String,
    reviewer_reference: String,
    valid_from_unix_seconds: u64,
    valid_until_unix_seconds: u64,
    exact_request_prescreen_covers_metered_charge: bool,
    invoice_adjustments_remain_separate: bool,
}

impl Review {
    pub(super) fn requires_web_off(&self) -> bool {
        self.profile == "independent_openrouter_serial_web_off_review_v2"
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    profile: String,
    workspace_id: String,
    credential_sha256: String,
    account_reference: String,
    route: String,
    key_face_nano_usd: Money,
    valid_from_unix_seconds: u64,
    valid_until_unix_seconds: u64,
    exclusive_sender_and_settings_custody: bool,
    upstream_coverage: String,
    // V1 attests to all defaults; V2 attests to other plugins separately
    // and requires an explicit web opt-out on every original wire.
    paid_default_plugins_disabled: Option<bool>,
    other_paid_plugins_inapplicable_and_web_override_permitted: Option<bool>,
    no_uncovered_request_cache_tool_or_reasoning_fees: bool,
    independent_account_observation_sha256: String,
}

pub(super) fn observation_digest(account_raw: &[u8]) -> Result<String, LabError> {
    let account: Account = serde_json::from_slice(account_raw).map_err(storage)?;
    lab_core::validate_digest(&account.independent_account_observation_sha256)?;
    Ok(account.independent_account_observation_sha256)
}
pub(super) fn verify(
    contract: &Originals,
    review: &Review,
    account_raw: &[u8],
    issuer: &Issuer,
    token: &str,
    capacity: &KeyCapacity,
    nonresetting: bool,
    window: Window,
) -> Result<(), LabError> {
    let account: Account = serde_json::from_slice(account_raw).map_err(storage)?;
    lab_core::validate_digest(&account.independent_account_observation_sha256)?;
    lab_core::validate_id(&review.reviewer_reference)?;
    let begin = u64::try_from(window.observed_at_unix_seconds).map_err(storage)?;
    let until = u64::try_from(window.cost_horizon_unix_seconds).map_err(storage)?;
    need(
        (review.profile == "independent_openrouter_serial_prescreen_review_v1" || review.requires_web_off())
            && review.terms_sha256 == contract.contract_sha256
            && sha(account_raw) == review.account_evidence_sha256
            && review.valid_from_unix_seconds <= begin
            && until <= review.valid_until_unix_seconds
            && review.exact_request_prescreen_covers_metered_charge
            && review.invoice_adjustments_remain_separate,
        "serial inference requires independently qualified prescreen and billing scope",
    )?;
    let plugin_scope = if review.requires_web_off() {
        account.profile == "openrouter_serial_web_override_workspace_v2"
            && account.other_paid_plugins_inapplicable_and_web_override_permitted == Some(true)
            && account.paid_default_plugins_disabled.is_none()
    } else {
        account.profile == "openrouter_exclusive_serial_workspace_v1"
            && account.paid_default_plugins_disabled == Some(true)
            && account.other_paid_plugins_inapplicable_and_web_override_permitted.is_none()
    };
    need(plugin_scope
        && account.workspace_id==issuer.workspace_id && account.credential_sha256==token
        && account.account_reference==issuer.account_reference && account.route==ROUTE
        && account.valid_from_unix_seconds<=begin && until<=account.valid_until_unix_seconds
        && account.exclusive_sender_and_settings_custody
        && account.upstream_coverage=="no_applicable_workspace_or_shared_inferencenet_credential"
        && account.no_uncovered_request_cache_tool_or_reasoning_fees
        && nonresetting && capacity.key_limit_nano_usd>Money::ZERO
        && account.key_face_nano_usd==capacity.key_limit_nano_usd
        && window.per_call>=account.key_face_nano_usd && capacity.remaining_nano_usd>Money::ZERO,
        "serial inference key, workspace, custody, route, plugins, expiry or per-call coverage differs")
}

/// The resulting check is bound to a head that the writer verifies at commit.
/// Read bound investigator requests across every investigation and authority generation.
/// Disregard never-sent attempts. Settlement must have an accepted provider charge
/// and the fresh, dedicated key total must agree with the sum of those charges.
pub(crate) fn check_previous(
    db: &rusqlite::Connection,
    artifacts: &lab_artifacts::ArtifactStore,
    account: &str,
    expected_used: Option<i64>,
) -> Result<(), LabError> {
    use lab_core::{
        billing::BillingData, execution, investigator::InvestigatorRequestData, provider,
    };
    let reader = crate::SqlReader(db);
    let mut requests=db.prepare("SELECT data_json FROM entities WHERE kind='investigator_request' AND json_extract(data_json,'$.route')=?1").map_err(storage)?;
    let rows = requests
        .query_map([ROUTE], |r| r.get::<_, String>(0))
        .map_err(storage)?;
    let mut paid = 0i64;
    for row in rows {
        let owned: InvestigatorRequestData =
            serde_json::from_str(&row.map_err(storage)?).map_err(storage)?;
        let (_, attempt) = execution::attempt(&reader, &owned.attempt_id)?;
        if attempt.consumption_command_id.is_none() {
            continue;
        }
        let source = artifacts.read(&owned.instrument_sha256).map_err(storage)?;
        let instrument = provider::decode_instrument(&source)?;
        let Some(instrument) = instrument else {
            continue;
        };
        if instrument.transport_profile != provider::LIVE_TRANSPORT_PROFILE
            || instrument.account_reference.as_deref() != Some(account)
        {
            continue;
        }
        let (_, exe) = execution::execution(&reader, &owned.execution_id)?;
        if attempt.status == execution::AttemptStatus::CancelledUnsent {
            // execution::attempt checked the closure's request, attempt, worker and
            // consumed command against the retained provider_unsent evidence.
            let attempts = exe.ledger.attempts();
            need(
                attempt.collection_id.is_some()
                    && !exe.hard_conflict
                    && exe.first_collection_id.is_none()
                    && !exe.ledger.needs_reconciliation()
                    && matches!(attempts, [only] if only.id() == owned.attempt_id
                        && only.settled() && only.known_cost() == Some(Money::ZERO))
                    && exe.ledger.settled_spend() == Money::ZERO
                    && exe.ledger.nominal_reservation() == Money::ZERO,
                "Kimi unsent closure retains conflicting execution or cost evidence",
            )?;
            continue;
        }
        let collection_id = exe
            .first_collection_id
            .as_ref()
            .ok_or_else(|| LabError::Conflict("prior Kimi effect still outstanding".into()))?;
        let (_, collection) = provider::collection(&reader, collection_id)?;
        let mut bills=db.prepare("SELECT data_json FROM entities WHERE kind='provider_billing' AND json_extract(data_json,'$.evidence.collection_id')=?1 LIMIT 2").map_err(storage)?;
        let bills = bills
            .query_map([collection_id], |r| r.get::<_, String>(0))
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        need(
            bills.len() == 1,
            "prior Kimi call needs its single accepted charge",
        )?;
        let bill: BillingData = serde_json::from_str(&bills[0]).map_err(storage)?;
        let e = &bill.evidence;
        need(
            !exe.hard_conflict
                && !exe.ledger.needs_reconciliation()
                && exe.ledger.attempts().len() == 1
                && exe.ledger.attempts()[0].settled()
                && exe.ledger.attempts()[0].known_cost() == Some(e.amount_nano_usd)
                && exe.ledger.settled_spend() == e.amount_nano_usd
                && e.binding == collection.binding
                && e.binding.account_reference.as_deref() == Some(account)
                && e.binding.route == ROUTE
                && e.binding.execution_id == exe.execution_id
                && e.binding.attempt_id == owned.attempt_id
                && e.binding.outcome.is_known()
                && attempt.collection_id.as_ref() == Some(collection_id),
            "prior Kimi charge or settlement remains unresolved",
        )?;
        paid = paid
            .checked_add(e.amount_nano_usd.get())
            .ok_or_else(|| LabError::Invalid("Kimi charge total overflow".into()))?;
    }
    need(
        expected_used.is_none_or(|used| paid == used),
        "fresh dedicated-key usage differs from attributable settled charges",
    )
}

#[cfg(feature = "activation-test-fixtures")]
impl crate::Store {
    /// Exercise the same ledger gate against disposable stores created by
    /// production command handlers. The fixture API only reads state.
    pub fn fixture_kimi_serial_balance(&self, account: &str, used: i64) -> Result<(), LabError> {
        check_previous(&self.connection, &self.artifacts, account, Some(used))
    }
}

pub(crate) fn check_open_reservations(
    db: &rusqlite::Connection,
    artifacts: &lab_artifacts::ArtifactStore,
    account: &str,
) -> Result<(), LabError> {
    // Read the canonical execution rows; a submit can reserve before its
    // investigator request has been bound. An unbound outstanding reservation
    // therefore also prevents another reservation for the same paid account.
    let mut query=db.prepare("SELECT data_json FROM entities WHERE kind='execution' AND json_extract(data_json,'$.resource_class')='investigator' AND json_extract(data_json,'$.ledger.nominal_reservation_nano_usd')>0").map_err(storage)?;
    let rows = query
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(storage)?;
    for row in rows {
        let e: lab_core::execution::ExecutionData =
            serde_json::from_str(&row.map_err(storage)?).map_err(storage)?;
        let raw = artifacts.read(&e.instrument_sha256).map_err(storage)?;
        if let Some(instrument) = lab_core::provider::decode_instrument(&raw)? {
            need(
                !(instrument.route == ROUTE
                    && instrument.transport_profile == lab_core::provider::LIVE_TRANSPORT_PROFILE
                    && instrument.account_reference.as_deref() == Some(account)),
                "prior Kimi reservation remains outstanding",
            )?;
        }
    }
    Ok(())
}
#[cfg(feature = "activation-test-fixtures")]
impl crate::Store {
    pub fn fixture_kimi_reservation_available(&self, account: &str) -> Result<(), LabError> {
        check_open_reservations(&self.connection, &self.artifacts, account)
    }
}

pub(crate) fn prepare_ledger_check(
    store: &crate::Store,
    command: &lab_core::Envelope,
    start: Option<&super::SerialBalance>,
) -> Result<Option<String>, LabError> {
    if start.is_none() && command.command_type != "execution.submit" {
        return Ok(None);
    }
    let before = crate::read_info(&store.connection)?.head;
    if let Some(balance) = start {
        let anchor=balance.anchor.as_ref().ok_or_else(||LabError::Invalid("Kimi acquisition missing pre-GET ledger head".into()))?;
        check_meter_order(&store.connection,&balance.account,anchor)?;
        check_previous(
            &store.connection,
            &store.artifacts,
            &balance.account,
            Some(balance.used),
        )?;
    } else if let Some(account) = crate::reserved_paid::serial_submit_account(
        command,
        &store.connection,
        &store.private_archives,
    )? {
        check_previous(&store.connection, &store.artifacts, &account, None)?;
        check_open_reservations(&store.connection, &store.artifacts, &account)?;
    } else {
        return Ok(None);
    }
    need(
        crate::read_info(&store.connection)?.head == before,
        "Kimi ledger changed during verification",
    )?;
    Ok(Some(before))
}

#[cfg(feature="activation-test-fixtures")]
impl crate::Store {
    pub fn fixture_kimi_meter_order(&self,account:&str, generation:&str,sequence:u64,head:&str)->Result<(),LabError>{
        check_meter_order(&self.connection,account,&LedgerAnchor{generation:generation.into(),sequence,head:head.into()})
    }
}
