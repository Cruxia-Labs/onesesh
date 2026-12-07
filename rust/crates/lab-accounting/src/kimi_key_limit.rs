//! Checks a retained OpenRouter GET /api/v1/key response for a proposed Kimi window.
//! Its caller must authenticate the observation, credential binding, observation
//! time, currency, tariff and actual billing treatment independently. Remaining
//! key credit is a capacity observation, never a promise about the final invoice.
use crate::{AccountingError, Money};
use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

type Result<T> = std::result::Result<T, AccountingError>;
fn invalid(message: &'static str) -> AccountingError {
    AccountingError::Invalid(message)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response<'a> {
    #[serde(borrow)]
    data: Key<'a>,
}

#[derive(Deserialize)]
struct Key<'a> {
    #[serde(borrow)]
    limit: &'a RawValue,
    limit_remaining: &'a RawValue,
    limit_reset: &'a RawValue,
    expires_at: &'a RawValue,
    include_byok_in_limit: bool,
    is_management_key: bool,
    is_provisioning_key: bool,
}

/// Integer nano-USD read directly from the JSON numeric token. Unsupported
/// precision/notation is an explicit failure, never rounded into spare capacity.
fn amount(value: &RawValue) -> Result<Money> {
    let (whole, frac) = value.get().split_once('.').unwrap_or((value.get(), ""));
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|x| x.is_ascii_digit())
        || frac.len() > 9
    {
        return Err(invalid(
            "key balance requires a nonnegative exact nano-USD number",
        ));
    }
    let n = whole
        .parse::<i64>()
        .ok()
        .and_then(|n| n.checked_mul(1_000_000_000))
        .and_then(|n| {
            n.checked_add(
                frac.bytes()
                    .fold(0_i64, |v, b| v * 10 + i64::from(b - b'0'))
                    * 10_i64.pow(9 - frac.len() as u32),
            )
        })
        .ok_or(AccountingError::Overflow)?;
    Money::new(n)
}

/// The end includes the last possible completion and any applicable charge
/// horizon, not just the last time a new request can start.
#[derive(Copy, Clone, Debug)]
pub struct Window {
    pub observed_at_unix_seconds: i64,
    pub starts_at_unix_seconds: i64,
    pub cost_horizon_unix_seconds: i64,
    pub per_call: Money,
    pub calls: u32,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct KeyCapacity {
    pub key_limit_nano_usd: Money,
    pub remaining_nano_usd: Money,
    pub episode_requirement_nano_usd: Money,
}

/// Metering metadata from the key endpoint. These fields alone cannot qualify a charge ceiling.
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum UpstreamMetering {
    Included,
    Excluded,
}

pub fn read_metering(original: &[u8], window: Window) -> Result<(KeyCapacity, UpstreamMetering)> {
    if original.is_empty() || original.len() > 64 * 1024 {
        return Err(invalid("key observation exceeds supported size"));
    }
    let key = serde_json::from_slice::<Response>(original)
        .map_err(|_| invalid("missing or malformed key observation fields"))?
        .data;
    if key.is_management_key || key.is_provisioning_key {
        return Err(invalid("privileged key cannot supply inference capacity"));
    }
    let limit = amount(key.limit)?;
    let remaining = amount(key.limit_remaining)?;
    if window.calls == 0 || window.per_call == Money::ZERO || remaining > limit {
        return Err(invalid("invalid call requirement or remaining limit"));
    }
    let total = Money::new(
        window
            .per_call
            .get()
            .checked_mul(i64::from(window.calls))
            .ok_or(AccountingError::Overflow)?,
    )?;
    let observed = DateTime::<Utc>::from_timestamp(window.observed_at_unix_seconds, 0)
        .ok_or(invalid("invalid observation timestamp"))?;
    let end = DateTime::<Utc>::from_timestamp(window.cost_horizon_unix_seconds, 0)
        .ok_or(invalid("invalid cost horizon"))?;
    if window.observed_at_unix_seconds < 0
        || window.observed_at_unix_seconds > window.starts_at_unix_seconds
        || window.starts_at_unix_seconds >= window.cost_horizon_unix_seconds
    {
        return Err(invalid("invalid observation or operating interval"));
    }
    // OpenRouter resets at midnight UTC; the week begins on Monday.
    let reset: Option<&str> =
        serde_json::from_str(key.limit_reset.get()).map_err(|_| invalid("invalid reset field"))?;
    let same_period = match reset {
        None => true,
        Some("daily") => observed.date_naive() == end.date_naive(),
        Some("weekly") => observed.iso_week() == end.iso_week(),
        Some("monthly") => (observed.year(), observed.month()) == (end.year(), end.month()),
        _ => return Err(invalid("unknown reset cadence")),
    };
    if !same_period {
        return Err(invalid("key resets inside cost horizon"));
    }
    let expiry: Option<&str> =
        serde_json::from_str(key.expires_at.get()).map_err(|_| invalid("invalid expiry field"))?;
    if let Some(s) = expiry {
        let ts = DateTime::parse_from_rfc3339(s).map_err(|_| invalid("invalid key expiry"))?;
        if ts <= end {
            return Err(invalid("key expires inside cost horizon"));
        }
    }
    let metering = if key.include_byok_in_limit {
        UpstreamMetering::Included
    } else {
        UpstreamMetering::Excluded
    };
    Ok((
        KeyCapacity {
            key_limit_nano_usd: limit,
            remaining_nano_usd: remaining,
            episode_requirement_nano_usd: total,
        },
        metering,
    ))
}

/// Standalone capacity checks require upstream metering.
pub fn inspect(original: &[u8], window: Window) -> Result<KeyCapacity> {
    let (capacity, metering) = read_metering(original, window)?;
    if metering == UpstreamMetering::Excluded {
        return Err(invalid("key excludes upstream charges"));
    }
    Ok(capacity)
}

pub fn check(original: &[u8], window: Window) -> Result<KeyCapacity> {
    let observed = inspect(original, window)?;
    if observed.episode_requirement_nano_usd > observed.remaining_nano_usd {
        return Err(AccountingError::BudgetExceeded);
    }
    Ok(observed)
}
