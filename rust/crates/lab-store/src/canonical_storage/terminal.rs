//! Closed, offline collection of unused Tiny public artifact allowance. This
//! operation reopens the retained receipt and each complete, named output.
use super::*;
use lab_core::operating_policy::{
    result_storage::{closure, Migration, MIGRATION_KEY},
    ResultAllocation, RESULT_ALLOCATION, RESULT_USAGE,
};
use lab_core::provider_storage::Limits;
use lab_core::{Envelope, StateReader, Transition};
use rusqlite::Connection;
use std::collections::BTreeMap;

fn row(r: &impl StateReader, key: &str) -> Result<lab_core::Entity, LabError> {
    r.entity(key)?
        .ok_or_else(|| invalid("terminal Tiny storage source is missing"))
}

fn evidence(
    r: &impl StateReader,
    public: &ArtifactStore,
    db: &Connection,
    generation: &str,
    id: &str,
    sealed: Option<&SealedPublicationJournal>,
) -> Result<closure::Request, LabError> {
    lab_core::validate_id(id)?;
    let origin: Migration = serde_json::from_value(row(r, MIGRATION_KEY)?.data).map_err(storage)?;
    let marker = row(r, &format!("{RESULT_ALLOCATION}:{id}"))?;
    let allocation: ResultAllocation =
        serde_json::from_value(marker.data.clone()).map_err(storage)?;
    need(
        marker.version == 1
            && allocation.execution_id == id
            && allocation.plan_sha256 == origin.plan_sha256,
        "terminal Tiny allocation or origin differs",
    )?;
    let t = &origin.accounting;
    let policy_row = row(r, &format!("operating_policy:{}", allocation.policy_id))?;
    let policy: lab_core::operating_policy::Document =
        serde_json::from_value(policy_row.data).map_err(storage)?;
    policy.validate()?;
    let selection = policy
        .result_storage
        .ok_or_else(|| invalid("terminal Tiny allocation policy lacks result storage"))?;
    need(
        policy_row.version == 1
            && policy.policy_id == allocation.policy_id
            && policy.generation == generation
            && selection.plan_sha256 == origin.plan_sha256
            && allocation.ordinal <= selection.maximum_executions
            && if allocation.ordinal <= t.legacy_allocations {
                selection.variable_pool.is_none()
            } else {
                selection.variable_pool.as_ref() == Some(t)
            },
        "terminal Tiny allocation disagrees with original policy",
    )?;
    let instrument_bytes = public
        .read(&allocation.instrument_sha256)
        .map_err(storage)?;
    let instrument = lab_core::tiny::decode_instrument(&instrument_bytes)?;
    need(
        matches!(
            instrument.adapter_release_sha256.as_str(),
            crate::tiny_release::POLICY_TRAIN | crate::tiny_release::POLICY_DRAW
        ),
        "terminal Tiny storage requires a qualified instrument",
    )?;
    let (scope, maximum) = match (
        allocation.ordinal <= t.legacy_allocations,
        allocation.publication_limits,
    ) {
        (true, None) if allocation.ordinal > 0 => ("policy_tiny_publication_v1", t.legacy_share),
        (false, Some(limits)) => ("policy_tiny_publication_v2", limits),
        _ => return Err(invalid("terminal Tiny publication scope differs")),
    };
    let digest = publication_binding(
        scope,
        generation,
        &marker,
        &t.publication_plan_sha256,
        &t.publication_guard_sha256,
    )?;
    let (_, execution) = execution::execution(r, id)?;
    let cid = execution
        .first_collection_id
        .as_deref()
        .ok_or_else(|| invalid("Tiny terminal collection is missing"))?;
    let (_, col) = execution::local_collection(r, cid)?;
    let binding = crate::local::verify_retained_collection(&col, public, db, generation)?;
    need(
        instrument.outputs.len() == binding.outputs.len()
            && instrument.outputs.iter().all(|slot| {
                binding.outputs.iter().any(|result| {
                    result.slot == slot.slot && result.size_bytes <= slot.maximum_bytes
                })
            }),
        "terminal Tiny custody requires every declared output",
    )?;
    let pool = ProtectedPublicationPoolV2::NewLifecycle;
    let maximum = migration::local_limits(maximum);
    let charge = match sealed {
        Some(journal) => journal.charged(pool, &digest, maximum),
        None => {
            let bound = public.bind_protected_publication_v2(pool, &digest, maximum).map_err(storage)?;
            public.protected_publication_charged_v2(&bound)
        }
    }.map_err(storage)?;
    Ok(closure::Request {
        execution_id: id.into(),
        collection_id: cid.into(),
        receipt_sha256: binding.receipt_sha256,
        publication_binding_sha256: digest,
        charged: Limits {
            maximum_payload_bytes: charge.maximum_payload_bytes,
            maximum_files: charge.maximum_files,
        },
    })
}

pub(crate) fn transition(
    command: &Envelope,
    r: &impl StateReader,
    public: &ArtifactStore,
    db: &Connection,
    generation: &str,
    sealed: Option<&SealedPublicationJournal>,
) -> Result<Transition, LabError> {
    let req = closure::request(command)?;
    let observed = evidence(r, public, db, generation, &req.execution_id, sealed)?;
    closure::close(command, r, &observed)
}

impl Store {
    pub fn preview_tiny_storage_close(
        &self,
        command_id: &str,
        execution_id: &str,
    ) -> Result<Envelope, LabError> {
        lab_core::validate_id(command_id)?;
        let info = self.info()?;
        let r = SqlReader(&self.connection);
        let req = evidence(
            &r,
            &self.artifacts,
            &self.connection,
            &info.generation,
            execution_id,
            None,
        )?;
        let allocation_key = format!("{RESULT_ALLOCATION}:{execution_id}");
        let allocation: ResultAllocation =
            serde_json::from_value(row(&r, &allocation_key)?.data).map_err(storage)?;
        let (execution, ex) = execution::execution(&r, execution_id)?;
        let mut preconditions = BTreeMap::new();
        for key in [
            allocation_key,
            format!("{RESULT_USAGE}:{}", allocation.plan_sha256),
            MIGRATION_KEY.into(),
            execution.key,
            format!("attempt:{}", ex.current_attempt_id),
            format!("local_collection:{}", req.collection_id),
            closure::closure_key(execution_id),
            "lab:control".into(),
            "resource_capacity:cpu".into(),
        ] {
            let version = r.entity(&key)?.map_or(0, |v| v.version);
            preconditions.insert(key, version);
        }
        let command = Envelope {
            schema_version: 2,
            command_id: command_id.into(),
            command_type: closure::COMMAND.into(),
            expected_head: Some(info.head),
            preconditions,
            payload: serde_json::to_value(&req).map_err(storage)?,
        };
        lab_core::validate_envelope(&command)?;
        closure::close(&command, &r, &req)?;
        Ok(command)
    }

    pub fn commit_tiny_storage_close(
        &mut self,
        command: &Envelope,
    ) -> Result<crate::Receipt, LabError> {
        closure::request(command)?;
        self.commit_bound_all_with_administrative(
            command,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(crate::StorageCommitEvidence::TinyTerminal),
            None,
        )
        .map(|(receipt, _)| receipt)
    }
}
