//! One-time inventory on the paused authoritative writer. Replays use the
//! retained opening balance and never query a later publication journal.
use super::*;
use lab_core::operating_policy::{
    result_storage::MIGRATION_KEY, Document, ResultAllocation, RESULT_ALLOCATION, RESULT_USAGE,
};
use rusqlite::{params, Connection};

pub(super) fn local_limits(l: lab_core::provider_storage::Limits) -> PublicationLimits {
    PublicationLimits {
        maximum_payload_bytes: l.maximum_payload_bytes,
        maximum_files: l.maximum_files,
    }
}

pub(crate) fn verify_opening(
    conn: &Connection,
    artifacts: &ArtifactStore,
    status: &CanonicalStorageStatusV1,
    document: &Document,
) -> Result<(), LabError> {
    let Some(selection) = &document.result_storage else {
        return Ok(());
    };
    let Some(terms) = &selection.variable_pool else {
        return Ok(());
    };
    if crate::read_entity(conn, MIGRATION_KEY)?.is_some() {
        return Ok(());
    }
    need(
        terms.legacy_allocations <= status.plan.maximum_tiny_allocations
            && terms.publication_plan_sha256 == status.plan_sha256
            && terms.publication_guard_sha256 == status.artifacts.stable_identity_sha256,
        "result migration physical epoch differs",
    )?;
    let legacy_key = format!("{RESULT_USAGE}:{}", selection.plan_sha256);
    let other: i64 = conn.query_row(
        "SELECT count(*) FROM entities WHERE kind='existing_host_allocation' OR (kind=?1 AND key<>?2)",
        params![RESULT_USAGE, legacy_key], |r| r.get(0)).map_err(storage)?;
    need(
        other == 0,
        "result migration requires reconciliation of other allocation owners",
    )?;
    let mut q = conn
        .prepare(
            "SELECT key FROM entities WHERE kind=?1 ORDER BY json_extract(data_json,'$.ordinal')",
        )
        .map_err(storage)?;
    let mut rows = q.query([RESULT_ALLOCATION]).map_err(storage)?;
    let mut count = 0u64;
    let mut outside = status.artifacts.new_lifecycle_charged;
    while let Some(row) = rows.next().map_err(storage)? {
        let key: String = row.get(0).map_err(storage)?;
        let entity = crate::read_entity(conn, &key)?
            .ok_or_else(|| invalid("missing old result allocation"))?;
        let allocation: ResultAllocation =
            serde_json::from_value(entity.data.clone()).map_err(storage)?;
        count = count
            .checked_add(1)
            .ok_or_else(|| invalid("legacy allocation count overflow"))?;
        need(
            entity.version == 1
                && count <= terms.legacy_allocations
                && allocation.ordinal == count
                && allocation.publication_limits.is_none()
                && allocation.plan_sha256 == selection.plan_sha256
                && key == format!("{RESULT_ALLOCATION}:{}", allocation.execution_id),
            "result migration legacy identity or ordinal differs",
        )?;
        let binding = publication_binding(
            "policy_tiny_publication_v1",
            &status.plan.generation,
            &entity,
            &terms.publication_plan_sha256,
            &terms.publication_guard_sha256,
        )?;
        let handle = artifacts
            .bind_protected_publication_v2(
                ProtectedPublicationPoolV2::NewLifecycle,
                &binding,
                local_limits(terms.legacy_share),
            )
            .map_err(storage)?;
        let covered = artifacts
            .protected_publication_charged_v2(&handle)
            .map_err(storage)?;
        outside.maximum_payload_bytes = outside
            .maximum_payload_bytes
            .checked_sub(covered.maximum_payload_bytes)
            .ok_or_else(|| invalid("result migration covered bytes exceed physical charges"))?;
        outside.maximum_files = outside
            .maximum_files
            .checked_sub(covered.maximum_files)
            .ok_or_else(|| invalid("result migration covered names exceed physical charges"))?;
    }
    need(
        artifacts
            .partitioned_publication_status()
            .map_err(storage)?
            == status.artifacts
            && count == terms.legacy_allocations
            && outside == local_limits(terms.unattributed_charged),
        "result migration inventory or unattributed physical charges differ",
    )
}
