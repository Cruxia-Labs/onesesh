//! Fixed private source for Kimi issuer observations. An administrator vets and
//! installs the acquisition and its originals. No caller-controlled paths or
//! account labels prove provider custody. This entry point has no send authority.
use crate::{
    provider_release::LoadedRelease,
    storage,
    systemd_identity::{FilePin, RootFile},
};
use lab_accounting::{
    kimi_key_limit::{self, KeyCapacity, UpstreamMetering, Window},
    Money,
};
use lab_core::{
    reserved_paid::{EnrollmentDocument, Selection},
    LabError,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    os::unix::fs::MetadataExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const ISSUER: &str = "/etc/research-lab/kimi-cost-issuer-v1.json";
pub(crate) const ROOT: &str = "/etc/research-lab/kimi-cost-issuer-v1";
// Versioned source identity is retained for offline replay across later collector revisions.
const COLLECTOR_SHA: &str = "26d60950f0470d50145f113dd1b7b4e4e7ad0d8b085279fac0fc2a31f1818ee2";
#[path = "kimi_serial.rs"]
pub(crate) mod serial;
const ANCHORED_COLLECTOR_SHA: &str = "ce06a7ae1c228d0f7f09f4f6bdbc3e805e4fd60123c8364a5701e37a957d8d9e";
const ROUTE: &str = "openrouter_inferencenet";
fn need(ok: bool, message: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Invalid(message.to_owned()))
    }
}
fn sha(raw: &[u8]) -> String {
    sagrada_lab::sha256(raw)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issuer {
    aggregate_reservation_nano_usd: Money,
    profile: String,
    sender_config_sha256: String,
    account_reference: String,
    workspace_id: String,
    /// An optional selection of independently qualified contract and review bytes.
    lifetime_contract: Option<Originals>,
    serial_prescreen: Option<Originals>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Current {
    acquisition_sha256: String,
    response_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Originals {
    contract_sha256: String,
    review_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acquisition {
    profile: String,
    endpoint: String,
    status: u16,
    credential_sha256: String,
    response_sha256: String,
    collector_sha256: String,
    ledger_before_request: Option<serial::LedgerAnchor>,
    started_unix_seconds: u64,
    finished_unix_seconds: u64,
}
#[derive(Deserialize)]
struct KeyBody {
    data: KeyFields,
}
#[derive(Deserialize)]
struct KeyFields {
    workspace_id: String,
    limit_reset: Box<serde_json::value::RawValue>,
}

fn load(path: &Path, digest: &str) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(digest)?;
    let f = RootFile::inspect_immutable_source(FilePin::new(path, digest)?, 65536)?;
    need(
        f.checked_metadata()?.mode() & 0o007 == 0,
        "Kimi original must be private",
    )?;
    f.original(65536)
}
fn original(digest: &str) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(digest)?;
    load(&Path::new(ROOT).join(format!("{digest}.json")), digest)
}

impl Issuer {
    fn serial(&self) -> bool {
        self.profile == serial::PROFILE
    }
    fn contract(&self) -> Result<&Originals, LabError> {
        match (
            self.profile.as_str(),
            &self.lifetime_contract,
            &self.serial_prescreen,
        ) {
            (serial::PROFILE, None, Some(c))
            | ("fixed_openrouter_kimi_key_issuer_v1", Some(c), None) => Ok(c),
            _ => Err(LabError::Invalid(
                "Kimi cost proof profile and evidence differ".into(),
            )),
        }
    }
    fn review_path(&self) -> &'static str {
        if self.serial() {
            serial::REVIEW_PATH
        } else {
            LIFETIME_REVIEW
        }
    }
}
fn key_observation(
    i: &Issuer,
    current: &Current,
    a: &Acquisition,
    body: &[u8],
    token_sha: &str,
    now: u64,
    mut window: Window,
) -> Result<(KeyCapacity, bool, UpstreamMetering), LabError> {
    need(
        ((a.profile == "openrouter_key_acquisition_v1" && a.collector_sha256==COLLECTOR_SHA && a.ledger_before_request.is_none())
             || (i.serial() && a.profile=="openrouter_key_acquisition_v2" && a.collector_sha256==ANCHORED_COLLECTOR_SHA && a.ledger_before_request.is_some()))
            && a.endpoint == "https://openrouter.ai/api/v1/key"
            && a.status == 200
            && a.response_sha256 == current.response_sha256
            && a.response_sha256 == sha(body)
            && a.credential_sha256 == token_sha,
        "Kimi key acquisition does not bind the collector, sender and exact response",
    )?;
    need(
        a.started_unix_seconds <= a.finished_unix_seconds
            && a.finished_unix_seconds <= now
            && now - a.started_unix_seconds <= 300,
        "Kimi key observation expired or future-dated",
    )?;
    window.observed_at_unix_seconds = i64::try_from(a.started_unix_seconds).map_err(storage)?;
    let k: KeyBody = serde_json::from_slice(body)
        .map_err(|_| LabError::Invalid("Kimi workspace or reset missing".into()))?;
    need(
        !i.workspace_id.is_empty() && i.workspace_id == k.data.workspace_id,
        "Kimi workspace differs",
    )?;
    let (capacity, metering) = kimi_key_limit::read_metering(body, window).map_err(storage)?;
    Ok((capacity, k.data.limit_reset.get() == "null", metering))
}

/// An independent administrator installs the accepted review at this fixed
/// path after examining the original provider terms and account evidence. A
/// policy-selected regular upload, credential-holder assertion or public quote
/// cannot create this attestation. The issuer cannot choose this path.
pub(crate) const LIFETIME_REVIEW: &str = "/etc/research-lab/kimi-qualified-lifetime-review-v1.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LifetimeReview {
    profile: String,
    terms_sha256: String,
    account_evidence_sha256: String,
    reviewer_reference: String,
    workspace_id: String,
    credential_sha256: String,
    key_face_nano_usd: Money,
    valid_from_unix_seconds: u64,
    valid_until_unix_seconds: u64,
    dedicated_key: bool,
    no_reset_or_limit_increase: bool,
    enforcement_includes_concurrent_and_delayed_charges: bool,
    all_fees_and_adjustments_covered: bool,
    upstream_billing: UpstreamCoverage,
    // Optional for older, metered-key proofs. This conclusion is part of the
    // independently installed review of its hash-bound original account evidence.
    upstream_absence: Option<UpstreamAbsence>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamAbsence {
    route: String,
    account_evidence_sha256: String,
    basis: AbsenceBasis,
    valid_from_unix_seconds: u64,
    valid_until_unix_seconds: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum AbsenceBasis {
    ProviderPreventsApplicableUpstreamCredentials,
    ExclusiveChangeControlExcludesApplicableUpstreamCredentials,
}

fn require_metering_scope(
    metering: UpstreamMetering,
    review: Option<&LifetimeReview>,
    observed: u64,
    horizon: u64,
) -> Result<(), LabError> {
    if metering == UpstreamMetering::Included {
        return Ok(());
    }
    let covered = review
        .and_then(|r| r.upstream_absence.as_ref().map(|s| (r, s)))
        .is_some_and(|(r, s)| {
            matches!(
                r.upstream_billing,
                UpstreamCoverage::WorkspaceHasNoApplicableUpstreamCredential
            ) && s.route == ROUTE
                && s.account_evidence_sha256 == r.account_evidence_sha256
                && s.valid_from_unix_seconds <= observed
                && horizon <= s.valid_until_unix_seconds
                && matches!(
                    s.basis,
                    AbsenceBasis::ProviderPreventsApplicableUpstreamCredentials
                        | AbsenceBasis::ExclusiveChangeControlExcludesApplicableUpstreamCredentials
                )
        });
    need(covered, "unmetered upstream requires independently qualified absence for the entire route and cost horizon")
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum UpstreamCoverage {
    WorkspaceHasNoApplicableUpstreamCredential,
    ActualUpstreamInvoicesIncludedInAbsoluteKeyLimit,
}

fn lifetime_bound(
    records: &Originals,
    review: &LifetimeReview,
    workspace: &str,
    credential: &str,
    now: u64,
    horizon: u64,
    nonresetting: bool,
    capacity: &KeyCapacity,
    per_call: Money,
) -> Result<(), LabError> {
    need(
        nonresetting
            && capacity.key_limit_nano_usd > Money::ZERO
            && per_call >= capacity.key_limit_nano_usd,
        "full nonresetting lifetime key limit must fit even one reservation",
    )?;
    lab_core::validate_digest(&review.account_evidence_sha256)?;
    lab_core::validate_id(&review.reviewer_reference)?;
    need(
        review.profile == "independently_reviewed_openrouter_absolute_lifetime_limit_v1"
            && review.terms_sha256 == records.contract_sha256
            && review.workspace_id == workspace
            && review.credential_sha256 == credential
            && review.key_face_nano_usd == capacity.key_limit_nano_usd
            && review.valid_from_unix_seconds <= now
            && review.valid_until_unix_seconds >= horizon
            && review.dedicated_key
            && review.no_reset_or_limit_increase
            && review.enforcement_includes_concurrent_and_delayed_charges
            && review.all_fees_and_adjustments_covered
            && matches!(
                review.upstream_billing,
                UpstreamCoverage::WorkspaceHasNoApplicableUpstreamCredential
                    | UpstreamCoverage::ActualUpstreamInvoicesIncludedInAbsoluteKeyLimit
            ),
        "dedicated-key total enforcement and all upstream billing lack qualified provider terms",
    )
}

fn current_record() -> Result<(Current, String), LabError> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let path = Path::new(ROOT).join("current-key.json");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&path)
        .map_err(storage)?;
    need(
        file.metadata().map_err(storage)?.is_file(),
        "Kimi current key selector is not a file",
    )?;
    let mut raw = Vec::new();
    file.take(4097).read_to_end(&mut raw).map_err(storage)?;
    need(
        !raw.is_empty() && raw.len() <= 4096,
        "Kimi current key selector size",
    )?;
    let digest = sha(&raw);
    let original = load(&path, &digest)?;
    Ok((serde_json::from_slice(&original).map_err(storage)?, digest))
}

pub(crate) fn observe_capacity(
    paid: &EnrollmentDocument,
    sender: &LoadedRelease,
) -> Result<Value, LabError> {
    need(
        cfg!(target_os = "linux") && unsafe { libc::geteuid() } != 0,
        "Kimi fixed issuer requires the nonroot Linux service",
    )?;
    lab_core::reserved_paid::validate_document(paid)?;
    let Selection::KimiSessionProviderV1 {
        issuer_sha256,
        maximum_turns,
        adapter_release_sha256,
        ..
    } = &paid.selection
    else {
        return Err(LabError::Invalid("Kimi session enrollment required".into()));
    };
    let stamp = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(storage)
    };
    let now = stamp()?;
    let horizon = paid
        .valid_until_unix_seconds
        .checked_add(u64::from(paid.maximum_timeout_seconds))
        .ok_or_else(|| LabError::Invalid("Kimi window overflow".into()))?;
    need(
        now >= paid.valid_from_unix_seconds && now < paid.valid_until_unix_seconds,
        "Kimi enrollment window is not open",
    )?;
    let raw = load(Path::new(ISSUER), issuer_sha256)?;
    let i: Issuer = serde_json::from_slice(&raw).map_err(storage)?;
    let cfg = sender.config();
    let cred = cfg
        .credentials
        .get(ROUTE)
        .ok_or_else(|| LabError::Invalid("missing Kimi credential".into()))?;
    need(
        (i.profile == "fixed_openrouter_kimi_key_issuer_v1" || i.serial())
            && cfg.release.is_kimi_session()
            && cfg.credentials.len() == 1
            && cfg.release.release_sha256 == *adapter_release_sha256
            && i.sender_config_sha256 == paid.sender_config_sha256
            && i.sender_config_sha256 == sender.config_sha256()
            && i.account_reference == paid.account_reference
            && i.account_reference == cred.account_reference
            && paid.workspace_id.is_none(),
        "Kimi issuer and sender scope differ",
    )?;
    let credential = Path::new(&cred.credential_file);
    let token = crate::fable_policy::token_digest(credential)?;
    let (current, selector_sha) = current_record()?;
    let a: Acquisition =
        serde_json::from_slice(&original(&current.acquisition_sha256)?).map_err(storage)?;
    let body = original(&current.response_sha256)?;
    let window = Window {
        observed_at_unix_seconds: 0,
        starts_at_unix_seconds: i64::try_from(now).map_err(storage)?,
        cost_horizon_unix_seconds: i64::try_from(horizon).map_err(storage)?,
        per_call: paid.maximum_reservation_nano_usd,
        calls: *maximum_turns,
    };
    let (capacity, nonresetting, metering) =
        key_observation(&i, &current, &a, &body, &token, now, window)?;
    let lifetime = i.lifetime_contract.as_ref();
    if i.serial() {
        need(a.ledger_before_request.is_some(),"live serial Kimi requires an ordered account observation")?;
        let c = i.contract()?;
        original(&c.contract_sha256)?;
        let review: serial::Review =
            serde_json::from_slice(&load(Path::new(i.review_path()), &c.review_sha256)?)
                .map_err(storage)?;
        let account = original(&review.account_evidence_sha256)?;
        let mut live_window = window;
        live_window.observed_at_unix_seconds =
            i64::try_from(a.started_unix_seconds).map_err(storage)?;
        serial::verify(
            c,
            &review,
            &account,
            &i,
            &token,
            &capacity,
            nonresetting,
            live_window,
        )?;
    } else if let Some(r) = lifetime {
        original(&r.contract_sha256)?;
        let raw_review = load(Path::new(LIFETIME_REVIEW), &r.review_sha256)?;
        let reviewed: LifetimeReview = serde_json::from_slice(&raw_review).map_err(storage)?;
        original(&reviewed.account_evidence_sha256)?;
        require_metering_scope(metering, Some(&reviewed), a.started_unix_seconds, horizon)?;
        lifetime_bound(
            r,
            &reviewed,
            &i.workspace_id,
            &token,
            now,
            horizon,
            nonresetting,
            &capacity,
            window.per_call,
        )?;
    } else {
        require_metering_scope(metering, None, a.started_unix_seconds, horizon)?;
    }
    let finish = stamp()?;
    need(
        crate::fable_policy::token_digest(credential)? == token
            && load(&Path::new(ROOT).join("current-key.json"), &selector_sha).is_ok()
            && finish >= now
            && finish < paid.valid_until_unix_seconds
            && finish - a.started_unix_seconds <= 300,
        "Kimi credential or observation window changed",
    )?;
    Ok(
        json!({"profile":"kimi_installed_key_capacity_observation_v1","acquisition_sha256":current.acquisition_sha256,
        "response_sha256":current.response_sha256,"issuer_sha256":issuer_sha256,"capacity":capacity,
        "maximum_episode_fits_key":capacity.episode_requirement_nano_usd <= capacity.remaining_nano_usd,
        "current_selector_sha256":selector_sha,"lifetime_total_bound_verified":lifetime.is_some(),"serial_prescreen_verified":i.serial(),"dispatch_authorized":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: u64 = 1_800_000_000;
    #[test]
    fn compiled_collector_matches_qualified_source() {
        assert_eq!(sha(include_bytes!("../../../../deploy/observe_kimi_key_v2.py")),ANCHORED_COLLECTOR_SHA);
        assert_eq!(
            sha(include_bytes!("../../../../deploy/observe_kimi_key_v1.py")),
            COLLECTOR_SHA
        );
    }
    fn money(n: i64) -> Money {
        Money::new(n).unwrap()
    }
    fn body() -> Vec<u8> {
        br#"{"data":{"workspace_id":"ws-a","limit":5,"limit_remaining":4.75,"limit_reset":null,"expires_at":null,"include_byok_in_limit":true,"is_management_key":false,"is_provisioning_key":false}}"#.to_vec()
    }
    fn window() -> Window {
        Window {
            observed_at_unix_seconds: 0,
            starts_at_unix_seconds: NOW as i64,
            cost_horizon_unix_seconds: NOW as i64 + 3600,
            per_call: money(5_000_000_000),
            calls: 4,
        }
    }
    fn issued(body: &[u8]) -> (Issuer, Current, Acquisition) {
        let hash = sha(body);
        (
            Issuer {
                aggregate_reservation_nano_usd: money(20_000_000_000),
                profile: "fixed_openrouter_kimi_key_issuer_v1".into(),
                sender_config_sha256: "a".repeat(64),
                account_reference: "owner".into(),
                workspace_id: "ws-a".into(),
                lifetime_contract: None,
                serial_prescreen: None,
            },
            Current {
                acquisition_sha256: "b".repeat(64),
                response_sha256: hash.clone(),
            },
            Acquisition {
                profile: "openrouter_key_acquisition_v1".into(),
                endpoint: "https://openrouter.ai/api/v1/key".into(),
                status: 200,
                collector_sha256: COLLECTOR_SHA.into(),
                credential_sha256: sha(b"fake"),
                response_sha256: hash,
                ledger_before_request:None,
                started_unix_seconds: NOW - 30,
                finished_unix_seconds: NOW - 29,
            },
        )
    }
    #[test]
    fn fresh_key_capacity_and_accounting_are_independent() {
        let b = body();
        let (i, r, a) = issued(&b);
        let (c, lifetime, _) =
            key_observation(&i, &r, &a, &b, &sha(b"fake"), NOW, window()).unwrap();
        assert!(lifetime);
        assert_eq!(c.remaining_nano_usd, money(4_750_000_000));
        assert_eq!(c.episode_requirement_nano_usd, money(20_000_000_000));
    }
    #[test]
    fn refuses_stale_wrong_sender_or_workspace_or_transport() {
        let b = body();
        let (i, r, mut a) = issued(&b);
        assert!(key_observation(&i, &r, &a, &b, &sha(b"other"), NOW, window()).is_err());
        assert!(key_observation(&i, &r, &a, &b, &sha(b"fake"), NOW + 400, window()).is_err());
        a.endpoint.push('/');
        assert!(key_observation(&i, &r, &a, &b, &sha(b"fake"), NOW, window()).is_err());
        let (mut i, r, a) = issued(&b);
        i.workspace_id = "other".into();
        assert!(key_observation(&i, &r, &a, &b, &sha(b"fake"), NOW, window()).is_err());
    }
    #[test]
    fn lifetime_requires_actual_enforcement_and_whole_face_per_turn() {
        let b = body();
        let (i, c, a) = issued(&b);
        let credential = sha(b"fake");
        let (capacity, nonreset, _) =
            key_observation(&i, &c, &a, &b, &credential, NOW, window()).unwrap();
        let terms = Originals {
            contract_sha256: "a".repeat(64),
            review_sha256: "b".repeat(64),
        };
        let mut verdict = LifetimeReview {
            profile: "independently_reviewed_openrouter_absolute_lifetime_limit_v1".into(),
            terms_sha256: terms.contract_sha256.clone(),
            account_evidence_sha256: "c".repeat(64),
            reviewer_reference: "independent-review".into(),
            workspace_id: i.workspace_id,
            credential_sha256: credential.clone(),
            key_face_nano_usd: window().per_call,
            valid_from_unix_seconds: NOW,
            valid_until_unix_seconds: NOW + 3600,
            dedicated_key: true,
            no_reset_or_limit_increase: true,
            enforcement_includes_concurrent_and_delayed_charges: true,
            all_fees_and_adjustments_covered: true,
            upstream_billing: UpstreamCoverage::WorkspaceHasNoApplicableUpstreamCredential,
            upstream_absence: None,
        };
        let run = |v: &LifetimeReview, reset, per| {
            lifetime_bound(
                &terms,
                v,
                "ws-a",
                &credential,
                NOW,
                NOW + 3600,
                reset,
                &capacity,
                per,
            )
        };
        assert!(run(&verdict, nonreset, window().per_call).is_ok());
        assert!(run(&verdict, false, window().per_call).is_err());
        assert!(run(&verdict, nonreset, money(4_999_999_999)).is_err());
        verdict.enforcement_includes_concurrent_and_delayed_charges = false;
        assert!(run(&verdict, nonreset, window().per_call).is_err());
        assert!(serde_json::from_str::<UpstreamCoverage>("\"byok_list_price\"").is_err());
    }
}

#[path = "kimi_paid_proof.rs"]
mod proof;
pub(crate) use proof::{
    live_deadline, qualify, same_serial_account, start_guard, verify_original, SerialBalance, StartGuard,
};
