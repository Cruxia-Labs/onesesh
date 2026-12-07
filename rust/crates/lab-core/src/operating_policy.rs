//! Shared supervised operating-policy contract.
//! Validation binds existing authority; installation and fresh admission remain
//! separate transactions. This module performs no host or provider operations.
use crate::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub mod result_storage;

pub const PROFILE: &str = "supervised_operating_policy_v1";
pub const USE_KIND: &str = "operating_policy_use";

/// Immutable admission attribution, not a bearer token or another start permit.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Consumption {
    pub schema_version: u32,
    pub policy_id: String,
    pub policy_sha256: String,
    pub policy_current_version: u64,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub consumption_command_id: String,
}

fn document_hash(document: &Document) -> Result<String, LabError> {
    Ok(format!("{:x}", Sha256::digest(canonical_record_bytes(&to_value(document)?)?)))
}

/// Append to the same transaction as first start consumption. Absence preserves
/// the original bytes of legacy effects. Current selection cannot be supplied
/// by an adapter, and replay cannot create a second consumption record.
pub(crate) fn consume(
    command: &Envelope, reader: &impl StateReader,
    execution: &execution::ExecutionData, attempt: &execution::AttemptData,
) -> Result<Option<Entity>, LabError> {
    let Some(policy) = current(reader)? else { return Ok(None); };
    let pointer = required(reader, "operating_policy_current:active")?;
    let use_key = key(USE_KIND, &attempt.attempt_id);
    require_precondition(command, &pointer.key)?;
    require_precondition(command, &use_key)?;
    if command.preconditions[&pointer.key] != pointer.version
        || command.preconditions[&use_key] != 0
        || command.command_type != "attempt.consume_start"
        || attempt.status != execution::AttemptStatus::StartConsumed
        || attempt.consumption_command_id.as_deref() != Some(command.command_id.as_str())
        || attempt.execution_id != execution.execution_id
        || execution.budget_id != policy.budget_id
    {
        return Err(conflict("operating policy consumption attribution changed"));
    }
    absent(reader, &use_key)?;
    let data = Consumption {
        schema_version: 1, policy_sha256: document_hash(&policy)?, policy_id: policy.policy_id,
        policy_current_version: pointer.version, execution_id: execution.execution_id.clone(),
        attempt_id: attempt.attempt_id.clone(),
        worker_id: attempt.worker_id.clone().ok_or_else(|| corrupt("consumption worker missing"))?,
        consumption_command_id: command.command_id.clone(),
    };
    Ok(Some(created(USE_KIND, &attempt.attempt_id, to_value(data)?)))
}

/// Read the original policy binding after pause, replacement or revocation.
/// This rechecks immutable references and attribution, never current permission.
pub fn consumed(reader: &impl StateReader, attempt_id: &str) -> Result<Option<Consumption>, LabError> {
    validate_id(attempt_id)?;
    let Some(entity) = read(reader, &key(USE_KIND, attempt_id))? else { return Ok(None); };
    let data: Consumption = parse_stored(&entity.data)?;
    validate_id(&data.policy_id)?;
    let policy_entity = required(reader, &key("operating_policy", &data.policy_id))?;
    let policy: Document = parse_stored(&policy_entity.data)?;
    policy.validate().map_err(|_| corrupt("consumed operating policy invalid"))?;
    let (_, attempt) = execution::attempt(reader, attempt_id)?;
    if entity.kind != USE_KIND || entity.version != 1 || data.schema_version != 1
        || data.attempt_id != attempt_id || data.policy_current_version == 0
        || policy_entity.kind != "operating_policy" || policy_entity.version != 1
        || policy.policy_id != data.policy_id || document_hash(&policy)? != data.policy_sha256
        || attempt.execution_id != data.execution_id
        || attempt.worker_id.as_deref() != Some(data.worker_id.as_str())
        || attempt.consumption_command_id.as_deref() != Some(data.consumption_command_id.as_str())
    { return Err(corrupt("consumed operating policy binding differs")); }
    Ok(Some(data))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub schema_version: u32,
    pub profile: String,
    pub policy_id: String,
    pub generation: String,
    pub activation_sha256: String,
    pub release_sha256: String,
    pub host_enrollment_sha256: String,
    pub budget_id: String,
    pub authority_reference_sha256: String,
    pub capabilities: Vec<String>,
    pub maximum_investigators: u32,
    pub maximum_cpu_jobs: u32,
    pub maximum_gpu_jobs: u32,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "resource_digest")]
    pub host_resource_allowance_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_storage: Option<ResultStorage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_tiny_predecessor_policy_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResultStorage {
    pub plan_sha256: String,
    pub maximum_executions: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variable_pool: Option<result_storage::VariablePool>,
    /// Installed file-entry ceiling on the original public pool. The migration
    /// and per-execution publication bindings retain their original identities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expanded_public_file_ceiling: Option<u64>,
}

impl ResultStorage {
    pub fn effective_pool(&self) -> Option<crate::provider_storage::Limits> {
        let mut pool = self.variable_pool.as_ref()?.pool;
        if let Some(files) = self.expanded_public_file_ceiling {
            pool.maximum_files = files;
        }
        Some(pool)
    }
}

pub const RESULT_ALLOCATION: &str = "policy_tiny_result_allocation";
pub const RECOVERY_RESULT_ALLOCATION: &str = "policy_tiny_attempt_allocation";
pub const RESULT_USAGE: &str = "policy_tiny_result_usage";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultAllocation {
    pub execution_id: String,
    pub instrument_sha256: String,
    pub plan_sha256: String,
    pub policy_id: String,
    pub ordinal: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_limits: Option<crate::provider_storage::Limits>,
}

pub(crate) fn reserve_tiny_result(
    command: &Envelope, reader: &impl StateReader, execution: &execution::ExecutionData,
    instrument: &crate::tiny::TinyInstrument,
) -> Result<Vec<Entity>, LabError> {
    let policy = current(reader)?.ok_or_else(|| conflict("successor Tiny requires operating policy"))?;
    let exact = policy.result_storage.as_ref().and_then(|s| s.variable_pool.as_ref())
        .map(|_| result_storage::publication_bound(instrument.outputs.iter().map(|o| o.maximum_bytes))).transpose()?;
    reserve_selected_result(command, reader, &policy, &execution.execution_id, &execution.instrument_sha256, exact)
}

fn reserve_selected_result(
    command: &Envelope,
    reader: &impl StateReader,
    policy: &Document,
    execution_id: &str,
    instrument_sha256: &str,
    exact: Option<crate::provider_storage::Limits>,
) -> Result<Vec<Entity>, LabError> {
    reserve_publication(command, reader, policy, execution_id, instrument_sha256, exact,
        (RESULT_ALLOCATION, execution_id))
}

/// A charged refusal permanently owns its original publication share. Reserve a
/// complete, separate share from the same pool before creating the new attempt.
pub(crate) fn reserve_recovery_result(
    command: &Envelope, reader: &impl StateReader, run: &execution::ExecutionData, attempt_id: &str,
    selected: &str,
) -> Result<Vec<Entity>, LabError> {
    let policy = current(reader)?.ok_or_else(|| conflict("recovery requires current Tiny policy"))?;
    let storage = policy.result_storage.as_ref().ok_or_else(|| conflict("Tiny result storage missing"))?;
    let original = required(reader, &key(RESULT_ALLOCATION, &run.execution_id))?;
    require_precondition(command, &original.key)?;
    let prior: ResultAllocation = parse_stored(&original.data)?;
    if document_hash(&policy)? != selected || prior.policy_id != policy.policy_id
        || prior.execution_id != run.execution_id || prior.instrument_sha256 != run.instrument_sha256
        || original.version != 1 || prior.plan_sha256 != storage.plan_sha256
        || storage.variable_pool.is_none() || prior.publication_limits.is_none()
        || prior.ordinal == 0 || prior.ordinal > storage.maximum_executions
    {
        return Err(conflict("recovery publication differs from original variable allocation"));
    }
    reserve_publication(command, reader, &policy, &run.execution_id, &run.instrument_sha256,
        prior.publication_limits, (RECOVERY_RESULT_ALLOCATION, attempt_id))
}

fn reserve_publication(
    command: &Envelope, reader: &impl StateReader, policy: &Document, execution_id: &str,
    instrument_sha256: &str, exact: Option<crate::provider_storage::Limits>, (kind, id): (&str, &str),
) -> Result<Vec<Entity>, LabError> {
    let storage = policy.result_storage.as_ref().ok_or_else(|| conflict("successor Tiny result storage missing"))?;
    let pointer = required(reader, "operating_policy_current:active")?;
    require_precondition(command, &pointer.key)?;
    let usage_key = key(RESULT_USAGE, &storage.plan_sha256);
    let allocation_key = key(kind, id);
    require_precondition(command, &usage_key)?;
    require_precondition(command, &allocation_key)?;
    absent(reader, &allocation_key)?;
    let previous = read(reader, &usage_key)?;
    let (data, ordinal, publication_limits) = result_storage::next(storage, previous.as_ref(), exact)?;
    let usage = match previous {
        Some(entity) => changed(entity, data)?,
        None => created(RESULT_USAGE, &storage.plan_sha256, data),
    };
    let allocation = ResultAllocation {
        execution_id: execution_id.to_owned(),
        instrument_sha256: instrument_sha256.to_owned(),
        plan_sha256: storage.plan_sha256.clone(),
        policy_id: policy.policy_id.clone(),
        ordinal, publication_limits,
    };
    Ok(vec![usage, created(kind, id, to_value(allocation)?)])
}

const CURRENT_KEY: &str = "operating_policy_current:active";

/// Explicit selection for the already provisioned local CPU worker. This
/// grants no financial qualification to the inherited portfolio.
pub(crate) fn local_tiny_selected(
    command: &Envelope,
    reader: &impl StateReader,
) -> Result<bool, LabError> {
    if !matches!(command.command_type.as_str(),
        "execution.scope_admit" | "execution.submit" | "attempt.claim" | "attempt.consume_start"
            | "execution.recover"
            | "experiment.permit_admit" | "investigator.experiment_submit")
    {
        return Ok(false);
    }
    if matches!(command.command_type.as_str(),
        "execution.scope_admit" | "execution.recover" | "experiment.permit_admit" | "investigator.experiment_submit")
        && command.payload.get("local_tiny_policy_sha256").is_none()
    {
        return Ok(false);
    }
    if command.command_type != "execution.scope_admit"
        && read(reader, CURRENT_KEY)?.is_none()
    {
        return Ok(false);
    }
    if crate::admin_registry::classify(command, reader, None)?.is_some() {
        return Ok(false);
    }
    let mut consumed_start_execution = None;
    let selected_hash = if crate::experiments::is_command(&command.command_type) {
        let (scope, requested) = match crate::experiments::request(command)? {
            crate::experiments::Command::Admit(p) => (p.scope_id, p.local_tiny_policy_sha256),
            crate::experiments::Command::Submit(p) => {
                let (_, batch) = crate::investigator_tools::batch(reader, &p.batch_id)?;
                let call = batch.calls.get(p.call_index as usize)
                    .ok_or_else(|| invalid("owned experiment call missing"))?;
                let crate::investigator_tools::ToolAction::SubmitExperiment { permit_id } = &call.action
                    else { return Err(conflict("owned experiment call does not select a permit")); };
                (crate::experiments::permit(reader, permit_id)?.1.scope_id, p.local_tiny_policy_sha256)
            }
            crate::experiments::Command::Revoke(_) => return Ok(false),
        };
        let selected = execution::scope(reader, &scope)?.1.local_tiny_policy_sha256;
        if requested.is_none() || selected != requested {
            return Err(conflict("owned experiment local Tiny policy differs from its admitted scope"));
        }
        selected
    } else { match execution::request(command)? {
        execution::Command::ScopeAdmit(p) => {
            if p.local_tiny_policy_sha256.is_some() && p.sandbox_enrollment_sha256.is_some() {
                return Err(conflict("local Tiny excludes sandbox enrollment"));
            }
            p.local_tiny_policy_sha256
        }
        execution::Command::Submit(p) => {
            execution::scope(reader, &p.scope_id)?.1.local_tiny_policy_sha256
        }
        execution::Command::Recover(p) => {
            let Some(requested) = p.local_tiny_policy_sha256 else { return Ok(false); };
            let (_, run) = execution::execution(reader, &p.execution_id)?;
            let (_, scope) = execution::scope(reader, &run.scope_id)?;
            if scope.local_tiny_policy_sha256.as_ref() != Some(&requested)
                || run.resource_class != execution::ResourceClass::Cpu
                || run.reservation_nano_usd != lab_accounting::Money::ZERO
                || run.ledger.original_reservation() != lab_accounting::Money::ZERO
                || run.provisioning.is_some() || run.admin_registry.is_some()
            {
                return Err(conflict("recovery differs from admitted local Tiny CPU scope"));
            }
            Some(requested)
        }
        execution::Command::Claim(p) | execution::Command::ConsumeStart(p) => {
            let (_, attempt) = execution::attempt(reader, &p.attempt_id)?;
            let (_, execution) = execution::execution(reader, &attempt.execution_id)?;
            let selected = execution::scope(reader, &execution.scope_id)?.1.local_tiny_policy_sha256;
            if command.command_type == "attempt.consume_start" {
                consumed_start_execution = Some(execution);
            }
            selected
        }
        _ => None,
    }};
    let Some(selected_hash) = selected_hash else { return Ok(false); };
    let policy = current(reader)?.ok_or_else(|| conflict("selected operating policy missing"))?;
    let pointer = required(reader, CURRENT_KEY)?;
    require_precondition(command, &pointer.key)?;
    if command.preconditions[CURRENT_KEY] != pointer.version
        || policy.result_storage.is_none()
    {
        return Err(conflict("local Tiny operating policy changed or lacks storage"));
    }
    if document_hash(&policy)? != selected_hash
        && !selected_tiny_predecessor(command, reader, &policy, &selected_hash)?
    {
        let execution = consumed_start_execution
            .ok_or_else(|| conflict("local Tiny scope policy changed"))?;
        let allocation_row = required(reader, &key(RESULT_ALLOCATION, &execution.execution_id))?;
        let allocation: ResultAllocation = parse_stored(&allocation_row.data)?;
        let prior_row = required(reader, &key("operating_policy", &allocation.policy_id))?;
        let prior: Document = parse_stored(&prior_row.data)?;
        let storage = policy.result_storage.as_ref().unwrap();
        if allocation_row.version != 1 || prior_row.version != 1
            || prior.policy_id != allocation.policy_id
            || document_hash(&prior)? != selected_hash
            || allocation.execution_id != execution.execution_id
            || allocation.instrument_sha256 != execution.instrument_sha256
            || allocation.plan_sha256 != storage.plan_sha256
            || !(1..=storage.maximum_executions).contains(&allocation.ordinal)
            || !compatible_local_start(&prior, &policy)
        {
            return Err(conflict("local Tiny start policy differs from reserved scope"));
        }
    }
    let (budget, _) = execution::budget(reader, &policy.budget_id)?;
    require_precondition(command, &budget.key)?;
    crate::handoff::check_handoff_budget(reader, &policy.budget_id)?;
    Ok(true)
}

fn selected_tiny_predecessor(
    command: &Envelope, reader: &impl StateReader, current: &Document, selected: &str,
) -> Result<bool, LabError> {
    let Some(id) = &current.local_tiny_predecessor_policy_id else { return Ok(false); };
    let row = required(reader, &key("operating_policy", id))?;
    let prior: Document = parse_stored(&row.data)?;
    if document_hash(&prior)? != selected {
        return Ok(false);
    }
    require_precondition(command, &row.key)?;
    if row.version != 1 || prior.policy_id != *id {
        return Err(conflict("local Tiny predecessor identity differs"));
    }
    for digest in [&prior.activation_sha256, &current.activation_sha256] {
        require_precondition(command, &key("authority_activation", digest))?;
    }
    verify_tiny_renewal(reader, &prior, current)?;
    Ok(true)
}

fn verify_tiny_renewal(reader: &impl StateReader, prior: &Document, current: &Document) -> Result<(), LabError> {
    let read_activation = |digest: &str| -> Result<activation::ActivationDocument, LabError> {
        let row = required(reader, &key("authority_activation", digest))?;
        let activation: activation::ActivationData = parse_stored(&row.data)?;
        if row.version != 1 || activation.activation_id != digest {
            return Err(conflict("local Tiny predecessor activation identity differs"));
        }
        Ok(activation.document)
    };
    let before = read_activation(&prior.activation_sha256)?;
    let after = read_activation(&current.activation_sha256)?;
    prior.validate_activation(&before)?;
    current.validate_activation(&after)?;
    if !provider_renewal_preserves_tiny(prior, current, &before, &after) {
        return Err(conflict("provider renewal changed the admitted local Tiny policy"));
    }
    Ok(())
}

/// The immutable operational scope continues to name its original activation.
/// Verify the explicitly named predecessor before using the live Tiny binding.
pub(crate) fn same_tiny_authority_after_renewal(
    reader: &impl StateReader, before: &activation::ActiveBinding, after: &activation::ActiveBinding,
) -> Result<bool, LabError> {
    let Some(current) = current(reader)? else { return Ok(false); };
    let Some(id) = &current.local_tiny_predecessor_policy_id else { return Ok(false); };
    let row = required(reader, &key("operating_policy", id))?;
    let prior: Document = parse_stored(&row.data)?;
    if row.version != 1 || prior.policy_id != *id || prior.activation_sha256 != before.activation_id
        || current.activation_sha256 != after.activation_id || before.current_version >= after.current_version
    {
        return Ok(false);
    }
    let mut comparable = after.clone();
    comparable.activation_id.clone_from(&before.activation_id);
    comparable.current_version = before.current_version;
    if comparable != *before {
        return Ok(false);
    }
    verify_tiny_renewal(reader, &prior, &current)?;
    Ok(true)
}

fn provider_renewal_preserves_tiny(
    prior: &Document, current: &Document,
    before: &activation::ActivationDocument, after: &activation::ActivationDocument,
) -> bool {
    let mut comparable = current.clone();
    comparable.activation_sha256.clone_from(&prior.activation_sha256);
    comparable.local_tiny_predecessor_policy_id.clone_from(&prior.local_tiny_predecessor_policy_id);
    if !compatible_local_start(prior, &comparable) || prior.activation_sha256 == current.activation_sha256 {
        return false;
    }
    let mut comparable = after.clone();
    for cap in &mut comparable.capabilities {
        let activation::Capability::Provider { capability_id, cost_bound_policy_sha256, .. } = cap else { continue; };
        let Some(activation::Capability::Provider { cost_bound_policy_sha256: previous_cost, .. }) =
            before.capabilities.iter().find(|old| old.id() == capability_id) else { return false; };
        cost_bound_policy_sha256.clone_from(previous_cost);
    }
    comparable == *before
}

/// A daemon replacement can refresh the checked host evidence for an existing
/// claim. The original activation, ceilings and storage reservation still bind.
fn compatible_local_start(prior: &Document, current: &Document) -> bool {
    let mut normalized = current.clone();
    normalized.policy_id.clone_from(&prior.policy_id);
    normalized.host_resource_allowance_sha256.clone_from(&prior.host_resource_allowance_sha256);
    normalized == *prior
}

pub(crate) fn local_tiny_scope(
    command: &Envelope,
    reader: &impl StateReader,
    scope: &execution::ScopeDocument,
    effects: Option<&std::collections::BTreeMap<String, activation::EffectBinding>>,
) -> Result<Option<String>, LabError> {
    if !local_tiny_selected(command, reader)? {
        return Ok(None);
    }
    let policy = current(reader)?.ok_or_else(|| conflict("selected operating policy missing"))?;
    let effects = effects.ok_or_else(|| conflict("local Tiny requires verified effect evidence"))?;
    if crate::existing_host::selected(command, reader)?.is_some()
        || crate::existing_host::staged::runtime::selected(command, reader)?.is_some()
    {
        return Err(conflict("local Tiny operating policy excludes predecessor authority"));
    }
    validate_local_tiny_scope(scope, effects, &policy)?;
    Ok(Some(document_hash(&policy)?))
}

fn validate_local_tiny_scope(
    scope: &execution::ScopeDocument,
    effects: &std::collections::BTreeMap<String, activation::EffectBinding>,
    policy: &Document,
) -> Result<(), LabError> {
    if scope.budget_id != policy.budget_id || scope.entries.is_empty()
        || effects.len() != scope.entries.len()
        || scope.entries.iter().any(|entry| {
            entry.remote_tiny_transport.is_some()
                || entry.resource_class != execution::ResourceClass::Cpu
                || entry.maximum_reservation_nano_usd != lab_accounting::Money::ZERO
                || !effects.get(&entry.specification_sha256).is_some_and(|effect|
                    matches!(&effect.effect, activation::Effect::Tiny { instrument, .. }
                        if matches!(instrument.adapter_release_sha256.as_str(),
                            activation::POLICY_TRAIN | activation::POLICY_DRAW)))
        })
    {
        return Err(conflict("local Tiny selection requires only exact zero-marginal-cost CPU effects"));
    }
    Ok(())
}

fn resource_digest<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

impl Document {
    pub fn validate(&self) -> Result<(), LabError> {
        for id in [&self.policy_id, &self.generation, &self.budget_id] {
            validate_id(id)?;
        }
        for digest in [
            &self.activation_sha256,
            &self.release_sha256,
            &self.host_enrollment_sha256,
            &self.authority_reference_sha256,
        ] {
            validate_digest(digest)?;
        }
        if self.schema_version != 1 || self.profile != PROFILE
            || self.capabilities.is_empty() || self.capabilities.len() > 16
            || !(1..=2).contains(&self.maximum_investigators)
            || !(1..=2).contains(&self.maximum_cpu_jobs)
            || self.maximum_gpu_jobs > 1
        {
            return Err(invalid("supervised operating policy bounds differ"));
        }
        if let Some(digest) = &self.host_resource_allowance_sha256 {
            validate_digest(digest)?;
        }
        if let Some(storage) = &self.result_storage {
            validate_digest(&storage.plan_sha256)?;
            if let Some(terms) = &storage.variable_pool { terms.validate(storage.maximum_executions)?; }
            if let Some(files) = storage.expanded_public_file_ceiling {
                if !storage.variable_pool.as_ref().is_some_and(|p| files > p.pool.maximum_files) {
                    return Err(invalid("expanded public file ceiling requires a larger variable pool"));
                }
            }
            if storage.maximum_executions == 0 || self.host_resource_allowance_sha256.is_none() {
                return Err(invalid("successor result storage bounds differ"));
            }
        }
        if let Some(predecessor) = &self.local_tiny_predecessor_policy_id {
            validate_id(predecessor)?;
            if predecessor == &self.policy_id || self.result_storage.is_none() {
                return Err(invalid("local Tiny predecessor requires a distinct policy and retained storage"));
            }
        }
        let mut selected = BTreeSet::new();
        for capability in &self.capabilities {
            validate_id(capability)?;
            if !selected.insert(capability) {
                return Err(invalid("duplicate operating capability"));
            }
        }
        Ok(())
    }

    /// Checks an immutable authority reference. The caller must additionally
    /// prove installation, current activation, mode, grants, funds and capacity.
    pub fn validate_activation(
        &self,
        activated: &activation::ActivationDocument,
    ) -> Result<(), LabError> {
        self.validate()?;
        activation::validate_document(activated)?;
        if self.activation_sha256 != activation::document_id(activated)?
            || self.generation != activated.target_generation
            || self.release_sha256 != activated.target_release_sha256
            || self.host_enrollment_sha256 != activated.enrollment_sha256
            || self.budget_id != activated.budget_id
            || self.authority_reference_sha256 != activated.source_authority_sha256
            || self.capabilities.iter().any(|id|
                !activated.capabilities.iter().any(|capability| capability.id() == id))
        {
            return Err(invalid("operating policy differs from activation"));
        }
        Ok(())
    }

    /// Applies to every resolved effect, including separately enrolled routes.
    /// This version selects only capabilities present in the activation document.
    pub(crate) fn require_selected(&self, capability_id: &str) -> Result<(), LabError> {
        if !self.capabilities.iter().any(|id| id == capability_id) {
            return Err(conflict("effect capability excluded by operating policy"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document() -> Document {
        Document {
            schema_version: 1, profile: PROFILE.into(), policy_id: "supervised-alpha".into(),
            generation: "test-generation".into(), activation_sha256: "a".repeat(64),
            release_sha256: "b".repeat(64), host_enrollment_sha256: "c".repeat(64),
            budget_id: "alpha".into(), authority_reference_sha256: "d".repeat(64),
            capabilities: vec!["tiny".into(), "fable".into()],
            maximum_investigators: 2, maximum_cpu_jobs: 1, maximum_gpu_jobs: 0,
            host_resource_allowance_sha256: None,
            result_storage: None,
            local_tiny_predecessor_policy_id: None,
        }
    }

    #[test]
    fn claimed_tiny_allows_new_host_evidence_with_same_authority() {
        let prior = document();
        let mut next = prior.clone();
        next.policy_id = "successor".into();
        next.host_resource_allowance_sha256 = Some("e".repeat(64));
        assert!(compatible_local_start(&prior, &next));
        next.maximum_cpu_jobs += 1;
        assert!(!compatible_local_start(&prior, &next));
        next.maximum_cpu_jobs = prior.maximum_cpu_jobs;
        next.activation_sha256 = "f".repeat(64);
        assert!(!compatible_local_start(&prior, &next));
    }

    #[test]
    fn provider_renewal_can_only_carry_forward_identical_tiny_authority() {
        let mut before: activation::ActivationDocument = serde_json::from_value(json!({
            "schema_version":1, "profile":"fixture", "provenance_profile":"fixture",
            "handoff_id":"handoff", "source_authority_sha256":"authority", "target_generation":"generation",
            "target_store_identity_sha256":"store", "target_release_sha256":"release", "budget_id":"budget",
            "retirement_plan_sha256":"plan", "retirement_receipt_sha256":"receipt",
            "retirement_completion_sha256":"completion", "capture_manifest_sha256":"capture",
            "custody_index_sha256":"custody", "obligation_mapping_sha256":"mapping",
            "enrollment_sha256":"enrollment", "verifier_sha256":"verifier", "capabilities":[
                {"kind":"provider","capability_id":"fable","route":"anthropic_direct","model":"fable",
                 "continuation_format":"format","adapter_release_sha256":"adapter","account_reference":"account",
                 "target_enrollment_sha256":"provider-target","cost_bound_policy_sha256":"old-issuer",
                 "maximum_timeout_seconds":60,"maximum_request_bytes":4096,"maximum_output_tokens":1024,
                 "minimum_reservation_nano_usd":1,"maximum_reservation_nano_usd":1},
                {"kind":"tiny","capability_id":"tiny","adapter_release_sha256":"tiny-release",
                 "target_enrollment_sha256":"tiny-target","maximum_timeout_seconds":180,
                 "maximum_input_bytes":1024,"maximum_output_bytes":4096,"maximum_reservation_nano_usd":0}
            ]
        })).unwrap();
        let prior = document();
        let mut next = prior.clone();
        next.policy_id = "renewed".into();
        next.local_tiny_predecessor_policy_id = Some(prior.policy_id.clone());
        next.activation_sha256 = "e".repeat(64);
        let mut after = before.clone();
        if let activation::Capability::Provider { cost_bound_policy_sha256, .. } = &mut after.capabilities[0] {
            *cost_bound_policy_sha256 = "new-issuer".into();
        }
        assert!(provider_renewal_preserves_tiny(&prior, &next, &before, &after));
        if let activation::Capability::Tiny { maximum_timeout_seconds, .. } = &mut before.capabilities[1] {
            *maximum_timeout_seconds += 1;
        }
        assert!(!provider_renewal_preserves_tiny(&prior, &next, &before, &after));
        next.maximum_cpu_jobs += 1;
        assert!(!provider_renewal_preserves_tiny(&prior, &next, &after, &after));
    }

    #[test]
    fn local_tiny_scope_rejects_paid_investigator_and_other_releases() {
        use crate::{activation::{Effect, EffectBinding}, execution::{ResourceClass, ScopeDocument, ScopeEntry}};
        let digest = "a".repeat(64);
        let policy = document();
        let mut scope = ScopeDocument {
            schema_version: 1,
            investigation_id: "episode".into(),
            plan_sha256: digest.clone(),
            budget_id: policy.budget_id.clone(),
            entries: vec![ScopeEntry {
                specification_sha256: digest.clone(),
                instrument_sha256: digest.clone(),
                request_sha256: digest.clone(),
                resource_class: ResourceClass::Cpu,
                maximum_reservation_nano_usd: lab_accounting::Money::ZERO,
                grant_ids: vec![],
                source_model_id: None,
                remote_tiny_transport: None,
            }],
        };
        let mut effect = EffectBinding {
            specification_sha256: digest.clone(),
            instrument_sha256: digest.clone(),
            request_sha256: digest.clone(),
            resource_class: ResourceClass::Cpu,
            reservation_nano_usd: lab_accounting::Money::ZERO,
            effect: Effect::Tiny {
                instrument: crate::tiny::TinyInstrument {
                    schema_version: 1,
                    profile: crate::tiny::PROFILE.into(),
                    adapter_release_sha256: activation::POLICY_TRAIN.into(),
                    timeout_seconds: 60,
                    inputs: vec![],
                    outputs: vec![],
                },
                operation: "initialize".into(),
                request_bytes: 1,
            },
        };
        let check = |scope: &ScopeDocument, effect: &EffectBinding| {
            validate_local_tiny_scope(scope, &[(digest.clone(), effect.clone())].into(), &policy)
        };
        check(&scope, &effect).unwrap();
        scope.entries[0].maximum_reservation_nano_usd = lab_accounting::Money::try_from(1i64).unwrap();
        assert!(check(&scope, &effect).is_err());
        scope.entries[0].maximum_reservation_nano_usd = lab_accounting::Money::ZERO;
        scope.entries[0].resource_class = ResourceClass::Investigator;
        assert!(check(&scope, &effect).is_err());
        scope.entries[0].resource_class = ResourceClass::Cpu;
        let Effect::Tiny { instrument, .. } = &mut effect.effect else { unreachable!() };
        instrument.adapter_release_sha256 = digest.clone();
        assert!(check(&scope, &effect).is_err());
    }

    #[test]
    fn owned_permit_local_policy_selection_is_opt_in_and_bound_to_its_scope() {
        use crate::{execution::{BudgetData, ResourceClass, ScopeData, ScopeDocument, ScopeEntry},
            science::GrantBinding};
        struct Rows(BTreeMap<String, Entity>);
        impl StateReader for Rows {
            fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
                Ok(self.0.get(key).cloned())
            }
        }
        let mut policy = document();
        let digest = "a".repeat(64);
        policy.host_resource_allowance_sha256 = Some("e".repeat(64));
        policy.result_storage = Some(ResultStorage { expanded_public_file_ceiling: None, plan_sha256: digest.clone(), maximum_executions: 1, variable_pool: None });
        let policy_hash = document_hash(&policy).unwrap();
        let scope = ScopeData {
            scope_id: "scope".into(), scope_sha256: digest.clone(),
            document: ScopeDocument { schema_version: 1, investigation_id: "episode".into(),
                plan_sha256: digest.clone(), budget_id: policy.budget_id.clone(),
                entries: vec![ScopeEntry { specification_sha256: digest.clone(),
                    instrument_sha256: digest.clone(), request_sha256: digest.clone(),
                    resource_class: ResourceClass::Cpu, maximum_reservation_nano_usd: lab_accounting::Money::ZERO,
                    grant_ids: vec!["fixture".into()], source_model_id: None, remote_tiny_transport: None }] },
            grant_bindings: vec![GrantBinding { grant_id: "fixture".into(), artifact_sha256: digest.clone(), version: 1 }],
            source_models: BTreeMap::new(), existing_host_policy: None,
            local_tiny_policy_sha256: Some(policy_hash.clone()),
        };
        let zero = lab_accounting::Money::ZERO;
        let budget = BudgetData { budget_id: policy.budget_id.clone(), approval_sha256: digest.clone(),
            authority: lab_accounting::Authority::new(zero, zero).unwrap(),
            totals: lab_accounting::IndexedBudget::empty(), opening: None };
        let rows = Rows([
            created("operating_policy_current", "active", json!({"policy_id":policy.policy_id})),
            created("operating_policy", &policy.policy_id, to_value(&policy).unwrap()),
            created("execution_scope", "scope", to_value(scope).unwrap()),
            created("budget", &policy.budget_id, to_value(&budget).unwrap()),
        ].into_iter().map(|row| (row.key.clone(), row)).collect());
        let mut command = Envelope { schema_version: 2, command_id: "permit".into(),
            expected_head: None, preconditions: [("operating_policy_current:active".into(),1),
                (key("budget", &policy.budget_id),1)].into(), command_type: "experiment.permit_admit".into(),
            payload: json!({"permit_id":"permit","scope_id":"scope","specification_sha256":digest,
                "hypothesis_grant_id":"fixture","intervention_grant_id":"fixture",
                "evidence_grant_ids":[],"output_slots":["training"]}) };
        assert!(!local_tiny_selected(&command, &rows).unwrap());
        command.payload["local_tiny_policy_sha256"] = json!("f".repeat(64));
        assert!(local_tiny_selected(&command, &rows).is_err());
        command.payload["local_tiny_policy_sha256"] = json!(policy_hash);
        let error = local_tiny_selected(&command, &rows).unwrap_err();
        assert!(error.to_string().contains("operating policy activation unavailable"));
    }

    include!("operating_policy/result_storage_tests.rs");

    #[test]
    fn replacement_policy_does_not_reset_result_slots() {
        #[derive(Default)]
        struct Rows(BTreeMap<String, Entity>);
        impl StateReader for Rows {
            fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
                Ok(self.0.get(key).cloned())
            }
        }
        let mut rows = Rows::default();
        let mut policy = document();
        let plan = "e".repeat(64);
        policy.result_storage = Some(ResultStorage { expanded_public_file_ceiling: None, plan_sha256: plan.clone(), maximum_executions: 1, variable_pool: None });
        let pointer = created("operating_policy_current", "active", json!({"policy_id": policy.policy_id}));
        rows.0.insert(pointer.key.clone(), pointer);
        let command = |id: &str, pointer: u64, used: u64| Envelope {
            schema_version: 2, command_id: id.into(), expected_head: None,
            preconditions: [
                ("operating_policy_current:active".into(), pointer),
                (key(RESULT_USAGE, &plan), used),
                (key(RESULT_ALLOCATION, id), 0),
            ].into(),
            command_type: "execution.submit".into(),
            payload: json!({
                "execution_id": id, "attempt_id": "attempt", "scope_id": "scope",
                "specification_sha256": plan, "instrument_sha256": plan, "request_sha256": plan,
                "resource_class": "cpu", "reservation_nano_usd": 0, "replication_of": null
            }),
        };
        validate_envelope(&command("first", 1, 0)).unwrap();
        let instrument = "f".repeat(64);
        let first = reserve_selected_result(&command("first", 1, 0), &rows, &policy, "first", &instrument, None).unwrap();
        for row in first { rows.0.insert(row.key.clone(), row); }
        assert!(reserve_selected_result(&command("first", 1, 1), &rows, &policy, "first", &instrument, None).is_err());
        policy.policy_id = "replacement".into();
        rows.0.get_mut("operating_policy_current:active").unwrap().version = 2;
        let err = reserve_selected_result(&command("second", 2, 1), &rows, &policy, "second", &instrument, None).unwrap_err();
        assert!(err.to_string().contains("result storage exhausted"), "{err}");
        assert_eq!(rows.0[&key(RESULT_USAGE, &plan)].data, json!({"used": 1}));
    }

    #[test]
    fn policy_roundtrip_and_strict_fields() {
        let d = document();
        d.validate().unwrap();
        let raw = serde_json::to_string(&d).unwrap();
        assert_eq!(serde_json::from_str::<Document>(&raw).unwrap(), d);
        let mut value = serde_json::to_value(&d).unwrap();
        assert!(value.get("host_resource_allowance_sha256").is_none());
        value["host_resource_allowance_sha256"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<Document>(value.clone()).is_err());
        value["host_resource_allowance_sha256"] = serde_json::json!("a".repeat(64));
        let with_allowance = serde_json::from_value::<Document>(value.clone()).unwrap();
        with_allowance.validate().unwrap();
        assert_ne!(document_hash(&with_allowance).unwrap(), document_hash(&d).unwrap());
        value["dispatch_authorized"] = serde_json::json!(true);
        assert!(serde_json::from_value::<Document>(value).is_err());
    }

    #[test]
    fn rejects_expansion_and_duplicate_capabilities() {
        let mut d = document();
        d.maximum_investigators = 3;
        assert!(d.validate().is_err());
        d = document();
        d.maximum_cpu_jobs = 3;
        assert!(d.validate().is_err());
        d = document();
        d.maximum_gpu_jobs = 2;
        assert!(d.validate().is_err());
        d = document();
        d.capabilities.push("tiny".into());
        assert!(d.validate().is_err());
    }

    #[test]
    fn separately_enrolled_capabilities_are_not_implicitly_selected() {
        let d = document();
        for id in ["admin-registry-123", "provisioning-123", "sandbox-123", "other-provider"] {
            assert!(d.require_selected(id).is_err());
        }
        d.require_selected("tiny").unwrap();
        d.require_selected("fable").unwrap();
    }
}


pub const INSTALL: &str = "operating_policy.install";

pub fn is_command(kind: &str) -> bool {
    kind == INSTALL
}

pub fn validate_command(command: &Envelope) -> Result<(), LabError> {
    let document: Document = payload(&command.payload)?;
    document.validate()
}

/// Install a selection constrained by current activation. This does not change
/// activation, grants, budget, pause state, or any existing execution record.
pub fn decide(command: &Envelope, reader: &impl StateReader) -> Result<Transition, LabError> {
    validate_command(command)?;
    if !is_command(&command.command_type) {
        return Err(invalid("unknown operating policy command"));
    }
    for (name, expected) in &command.preconditions {
        if read(reader, name)?.map_or(0, |entity| entity.version) != *expected {
            return Err(conflict("operating policy version changed"));
        }
    }
    let document: Document = payload(&command.payload)?;
    let (activation_pointer, active) = activation::require_active(reader)?
        .ok_or_else(|| conflict("operating policy requires active authority"))?;
    document.validate_activation(&active.document)?;
    let control = required(reader, "lab:control")?;
    let pause: LabPause = parse_stored(&control.data)?;
    if !pause.paused {
        return Err(conflict("operating policy installation requires paused lab"));
    }
    let (budget, _) = execution::budget(reader, &document.budget_id)?;
    let document_key = key("operating_policy", &document.policy_id);
    let pointer_key = key("operating_policy_current", "active");
    for name in [&activation_pointer.key, &control.key, &budget.key, &document_key, &pointer_key] {
        require_precondition(command, name)?;
    }
    absent(reader, &document_key)?;
    let old_pointer = read(reader, &pointer_key)?;
    let pointer = json!({"policy_id":document.policy_id});
    let pointer_write = match old_pointer {
        Some(entity) => changed(entity, pointer)?,
        None => created("operating_policy_current", "active", pointer),
    };
    let mut writes = result_storage::installation(command, reader, &document)?;
    writes.extend([created("operating_policy", &document.policy_id, to_value(&document)?), pointer_write]);
    Ok(Transition {
        writes,
        outcome: json!({
            "policy_id":document.policy_id,
            "activation_sha256":document.activation_sha256,
            "lab_paused":true,
            "dispatch_authorized":false,
            "funding_changed":false
        }),
    })
}

/// Read retained selection even when authority is revoked. This is inspection,
/// never permission to admit work. Corruption remains an error, not "unavailable".
pub fn retained(reader: &impl StateReader) -> Result<Option<Document>, LabError> {
    let Some(pointer) = read(reader, "operating_policy_current:active")? else {
        return Ok(None);
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pointer { policy_id: String }
    let selected: Pointer = parse_stored(&pointer.data)?;
    validate_id(&selected.policy_id)?;
    let entity = required(reader, &key("operating_policy", &selected.policy_id))?;
    let document: Document = parse_stored(&entity.data)?;
    if pointer.kind != "operating_policy_current" || entity.kind != "operating_policy"
        || entity.version != 1 || document.policy_id != selected.policy_id
    {
        return Err(corrupt("operating policy identity differs"));
    }
    document.validate().map_err(|_| corrupt("stored operating policy invalid"))?;
    Ok(Some(document))
}

/// Read and revalidate for admission. Absence preserves legacy admission.
pub fn current(reader: &impl StateReader) -> Result<Option<Document>, LabError> {
    let Some(document) = retained(reader)? else { return Ok(None); };
    let (_, active) = activation::require_active(reader)?
        .ok_or_else(|| conflict("operating policy activation unavailable"))?;
    document.validate_activation(&active.document)?;
    Ok(Some(document))
}

/// Known installation prerequisites and explicitly unevaluated job checks.
/// All fields come from this reader; no remote inspection or recovery is run.
pub fn inspect(reader: &impl StateReader) -> Result<Value, LabError> {
    let policy = retained(reader)?;
    let paused = read(reader, "lab:control")?
        .map(|entity| parse_stored::<LabPause>(&entity.data).map(|control| control.paused))
        .transpose()?;
    let mut unmet = Vec::new();
    if policy.is_none() { unmet.push("operating_policy_not_installed"); }
    match paused {
        Some(true) => unmet.push("lab_paused"),
        None => unmet.push("lab_control_unavailable"),
        Some(false) => (),
    }
    let activation_binding = match activation::require_active(reader) {
        Ok(Some((_, active))) => match &policy {
            Some(document) if document.validate_activation(&active.document).is_err() => {
                unmet.push("operating_policy_activation_mismatch");
                "mismatched"
            }
            Some(_) => "matched",
            None => "policy_absent",
        },
        Ok(None) | Err(LabError::Conflict(_)) => {
            unmet.push("operational_activation_unavailable");
            "unavailable"
        }
        Err(error) => return Err(error),
    };
    Ok(json!({
        "schema_version":1, "policy":policy, "read_only":true,
        "lab_paused":paused, "activation_binding":activation_binding,
        "unmet_prerequisites":unmet, "dispatch_authorized":false,
        "job_eligibility":"not_evaluated",
        "admission_checks_required":["mode","grants","funds","ownership","capacity","worker_or_provider_readiness"]
    }))
}

pub fn capacity(reader: &impl StateReader, resource: execution::ResourceClass)
    -> Result<usize, LabError>
{
    let Some(policy) = current(reader)? else { return Ok(resource.capacity()); };
    Ok(match resource {
        execution::ResourceClass::Cpu => policy.maximum_cpu_jobs,
        execution::ResourceClass::Gpu => policy.maximum_gpu_jobs,
        execution::ResourceClass::Investigator => policy.maximum_investigators,
    } as usize)
}
