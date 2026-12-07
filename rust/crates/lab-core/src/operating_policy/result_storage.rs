//! One-way migration of the original execution counter to instrument-sized
//! reservations on the same physical public pool. Counts never decrease.
use super::*;
use crate::provider_storage::{Limits, ZERO};
pub mod closure;

pub const MIGRATION: &str = "policy_tiny_result_migration";
pub const MIGRATION_KEY: &str = "policy_tiny_result_migration:active";
pub const RECEIPT_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VariablePool {
    pub schema_version: u32,
    pub legacy_allocations: u64,
    pub legacy_share: Limits,
    pub pool: Limits,
    pub unattributed_charged: Limits,
    pub publication_plan_sha256: String,
    pub publication_guard_sha256: String,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Migration {
    pub plan_sha256: String,
    pub accounting: VariablePool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VariableUsage {
    schema_version: u32,
    used: u64,
    reserved: Limits,
    /// Version 3 retains gross historical reservations and subtracts only
    /// unused shares authenticated by terminal, publication-fenced closures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    released: Option<Limits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expanded_public_file_ceiling: Option<u64>,
}

fn difference(total: Limits, part: Limits) -> Result<Limits, LabError> {
    if !total.contains(part) {
        return Err(conflict("Tiny result limits underflow"));
    }
    Ok(Limits {
        maximum_payload_bytes: total.maximum_payload_bytes - part.maximum_payload_bytes,
        maximum_files: total.maximum_files - part.maximum_files,
    })
}

impl VariableUsage {
    fn net(&self, terms: &VariablePool) -> Result<Limits, LabError> {
        if !matches!(
            (self.schema_version, self.released, self.expanded_public_file_ceiling),
            (2, None, None) | (3, Some(_), None) | (4, _, Some(_))
        ) || self.expanded_public_file_ceiling.is_some_and(|n| n <= terms.pool.maximum_files)
            || self.used < terms.legacy_allocations
            || !self.reserved.contains(terms.opening_reservation()?)
        {
            return Err(conflict("Tiny gross reservation differs"));
        }
        let net = difference(self.reserved, self.released.unwrap_or(ZERO))?;
        let mut pool = terms.pool;
        pool.maximum_files = self.expanded_public_file_ceiling.unwrap_or(pool.maximum_files);
        if !net.contains(terms.unattributed_charged) || !pool.contains(net) {
            return Err(conflict("Tiny effective reservation exceeds pool"));
        }
        Ok(net)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyUsage {
    used: u64,
}

impl VariablePool {
    fn opening_reservation(&self) -> Result<Limits, LabError> {
        let product = |value: u64| {
            self.legacy_allocations
                .checked_mul(value)
                .ok_or_else(|| invalid("legacy result allocation overflow"))
        };
        self.unattributed_charged.checked_add(Limits {
            maximum_payload_bytes: product(self.legacy_share.maximum_payload_bytes)?,
            maximum_files: product(self.legacy_share.maximum_files)?,
        })
    }

    pub(super) fn validate(&self, maximum: u64) -> Result<(), LabError> {
        validate_digest(&self.publication_plan_sha256)?;
        validate_digest(&self.publication_guard_sha256)?;
        if self.schema_version != 2
            || self.legacy_allocations > maximum
            || self.legacy_share.maximum_payload_bytes == 0
            || self.legacy_share.maximum_files < 2
            || !self.pool.contains(self.legacy_share)
            || !self.pool.contains(self.opening_reservation()?)
        {
            return Err(invalid("variable Tiny result storage bounds differ"));
        }
        Ok(())
    }
}

pub fn publication_bound(output_sizes: impl IntoIterator<Item = u64>) -> Result<Limits, LabError> {
    output_sizes.into_iter().try_fold(
        Limits {
            maximum_payload_bytes: 2 * RECEIPT_BYTES,
            maximum_files: 2,
        },
        |total, bytes| {
            total.checked_add(Limits {
                maximum_payload_bytes: bytes
                    .checked_mul(2)
                    .ok_or_else(|| invalid("local publication bound overflow"))?,
                maximum_files: 2,
            })
        },
    )
}

/// A non-storage policy may suspend admissions. The singleton survives it.
pub(super) fn installation(
    c: &Envelope,
    r: &impl StateReader,
    doc: &Document,
) -> Result<Vec<Entity>, LabError> {
    let Some(storage) = doc.result_storage.as_ref() else {
        return Ok(vec![]);
    };
    let marker = read(r, MIGRATION_KEY)?;
    let Some(terms) = storage.variable_pool.as_ref() else {
        return if marker.is_none() {
            Ok(vec![])
        } else {
            Err(conflict(
                "result allocator cannot return to legacy accounting",
            ))
        };
    };
    require_precondition(c, MIGRATION_KEY)?;
    let migration = Migration {
        plan_sha256: storage.plan_sha256.clone(),
        accounting: terms.clone(),
    };
    if let Some(row) = marker {
        if row.version != 1 || parse_stored::<Migration>(&row.data)? != migration {
            return Err(conflict("existing result migration terms differ"));
        }
        let usage = required(r, &key(RESULT_USAGE, &storage.plan_sha256))?;
        let mut u: VariableUsage = parse_stored(&usage.data)?;
        u.net(terms)?;
        if u.expanded_public_file_ceiling == storage.expanded_public_file_ceiling {
            return Ok(vec![]);
        }
        let current = u.expanded_public_file_ceiling.unwrap_or(terms.pool.maximum_files);
        if !storage.expanded_public_file_ceiling.is_some_and(|n| n > current) {
            return Err(conflict("installed public file ceiling cannot be withdrawn"));
        }
        require_precondition(c, &usage.key)?;
        u.schema_version = 4;
        u.expanded_public_file_ceiling = storage.expanded_public_file_ceiling;
        return Ok(vec![changed(usage, to_value(u)?)?]);
    }
    if storage.expanded_public_file_ceiling.is_some() {
        return Err(conflict("public file expansion requires an existing migration"));
    }
    let prior = retained(r)?
        .and_then(|p| p.result_storage)
        .ok_or_else(|| conflict("legacy result policy required for migration"))?;
    if prior.plan_sha256 != storage.plan_sha256
        || prior.variable_pool.is_some()
        || terms.legacy_allocations > prior.maximum_executions
    {
        return Err(conflict(
            "result migration requires original legacy accounting identity",
        ));
    }
    let usage_key = key(RESULT_USAGE, &storage.plan_sha256);
    require_precondition(c, &usage_key)?;
    let old = read(r, &usage_key)?;
    let used = old
        .as_ref()
        .map(|e| parse_stored::<LegacyUsage>(&e.data))
        .transpose()?
        .map_or(0, |u| u.used);
    if used != terms.legacy_allocations {
        return Err(conflict("result migration legacy count changed"));
    }
    let opening = to_value(VariableUsage {
        schema_version: 2,
        used,
        reserved: terms.opening_reservation()?,
        released: None,
        expanded_public_file_ceiling: None,
    })?;
    let usage = match old {
        Some(entity) => changed(entity, opening)?,
        None => created(RESULT_USAGE, &storage.plan_sha256, opening),
    };
    Ok(vec![
        created(MIGRATION, "active", to_value(migration)?),
        usage,
    ])
}

pub(super) fn next(
    storage: &ResultStorage,
    previous: Option<&Entity>,
    exact: Option<Limits>,
) -> Result<(Value, u64, Option<Limits>), LabError> {
    let exhausted = || conflict("successor Tiny result storage exhausted");
    let (used, usage) = match &storage.variable_pool {
        None => (
            previous
                .map(|e| parse_stored::<LegacyUsage>(&e.data))
                .transpose()?
                .map_or(0, |u| u.used),
            None,
        ),
        Some(terms) => {
            let mut u: VariableUsage = parse_stored(
                &previous
                    .ok_or_else(|| conflict("result migration missing"))?
                    .data,
            )?;
            let exact = exact.ok_or_else(|| conflict("verified Tiny output contract missing"))?;
            if !terms.legacy_share.contains(exact) || exact == ZERO {
                return Err(conflict("variable Tiny result reservation differs"));
            }
            if storage.expanded_public_file_ceiling != u.expanded_public_file_ceiling {
                return Err(conflict("public file ceiling differs from installed accounting"));
            }
            let pool = storage.effective_pool().ok_or_else(exhausted)?;
            if !pool.contains(u.net(terms)?.checked_add(exact)?) {
                return Err(exhausted());
            }
            u.reserved = u.reserved.checked_add(exact)?;
            (u.used, Some(u))
        }
    };
    let ordinal = used
        .checked_add(1)
        .filter(|v| *v <= storage.maximum_executions)
        .ok_or_else(exhausted)?;
    let publication_limits = usage.as_ref().and(exact);
    let data = match usage {
        Some(mut u) => {
            u.used = ordinal;
            to_value(u)?
        }
        None => json!({"used": ordinal}),
    };
    Ok((data, ordinal, publication_limits))
}
