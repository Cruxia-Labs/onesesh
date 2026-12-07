//! Private, append-only provider custody allocations over the canonical guard.
//! The typed proof owns exact originals; neither a request hash nor caller JSON
//! alone grants protected publication, transport permission or spending.
use crate::{request_hash, storage, Receipt, SqlReader, Store};
use lab_artifacts::{ArchiveStore, ArtifactStore, BoundPublicationV2, ProtectedPublicationPoolV2, PublicationLimits};
use lab_core::{provider_storage as core, Entity, Envelope, LabError, StateReader, Transition};
use serde::Serialize;
use std::{collections::BTreeMap, path::PathBuf};

fn invalid(s: &str) -> LabError { LabError::Invalid(s.into()) }
fn conflict(s: &str) -> LabError { LabError::Conflict(s.into()) }
fn record<T: Serialize>(v: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(v).map_err(storage)?)
}
fn limits(v: PublicationLimits) -> core::Limits { core::Limits { maximum_payload_bytes:v.maximum_payload_bytes, maximum_files:v.maximum_files } }
fn publication_limits(v: core::Limits) -> PublicationLimits { PublicationLimits { maximum_payload_bytes:v.maximum_payload_bytes, maximum_files:v.maximum_files } }
fn required(r: &impl StateReader, k: &str) -> Result<Entity, LabError> {
    r.entity(k)?.ok_or_else(|| invalid("provider storage retained row missing"))
}
fn load_plan(archives: &ArchiveStore, sha: &str) -> Result<core::Plan, LabError> {
    let bytes = archives.read(sha).map_err(storage)?;
    if bytes.len() > core::MAX_PLAN_BYTES { return Err(invalid("provider storage plan byte bound")); }
    let p: core::Plan = serde_json::from_value(lab_core::decode_record_json(&bytes)?).map_err(storage)?;
    core::validate_plan(&p)?;
    if record(&p)? != bytes || core::plan_digest(&p)? != sha { return Err(invalid("provider storage plan bytes differ")); }
    Ok(p)
}
fn root_matches(p: &core::Plan, s: &crate::canonical_storage::CanonicalStorageStatusV1, generation: &str) -> Result<(), LabError> {
    if p.authority_generation != generation || p.canonical_plan_sha256 != s.plan_sha256
        || p.guard_identity_sha256 != s.provider_private.stable_identity_sha256
        || p.pool != limits(s.provider_private.plan.new_lifecycle_growth)
        || p.tiny_reserved != limits(s.tiny_reserved.provider_private)
        || !limits(s.provider_private.new_lifecycle_charged).contains(p.baseline_charged) {
        return Err(conflict("provider storage guarded root identity differs"));
    }
    Ok(())
}
fn instruments(p: &core::Plan, artifacts: &ArtifactStore) -> Result<(), LabError> {
    for e in &p.entries {
        let instrument = lab_core::provider::decode_instrument(&artifacts.read(&e.instrument_sha256).map_err(storage)?)?;
        if instrument.is_none() { return Err(invalid("protected provider storage requires a fixed bridge instrument")); }
    }
    Ok(())
}

pub struct VerifiedProviderStorageCommand {
    command: Envelope,
    generation: String,
    private_root: PathBuf,
    artifacts: ArtifactStore,
    private: ArtifactStore,
    archives: ArchiveStore,
    evidence: core::Evidence,
}
impl VerifiedProviderStorageCommand {
    pub fn command(&self) -> &Envelope { &self.command }
    /// Identity only: duplicate receipt reads must survive later usage growth.
    pub(crate) fn check_store(&self, store: &Store) -> Result<(), LabError> {
        if store.info()?.generation != self.generation || store.private_artifacts.root() != self.private_root {
            return Err(conflict("provider storage proof belongs to another Store"));
        }
        let actual = store.canonical_storage_status()?;
        root_matches(&self.evidence.plan, &actual, &self.generation)?;
        if self.command.command_type == core::CLOSE_COMMAND {
            if std::sync::Arc::strong_count(&store._writer_lock) != 1 {
                return Err(conflict("provider storage close requires all publishers to be dropped"));
            }
            return Ok(());
        }
        let p = core::request(&self.command)?;
        if load_plan(&store.private_archives, &p.plan_sha256)? != self.evidence.plan {
            return Err(invalid("provider storage retained proof changed"));
        }
        Ok(())
    }
    pub(crate) fn transition(&self, command: &Envelope, reader: &impl StateReader, generation: &str) -> Result<Transition, LabError> {
        if request_hash(command)? != request_hash(&self.command)? || generation != self.generation {
            return Err(invalid("provider storage command proof differs"));
        }
        let current = crate::canonical_storage::status(&self.artifacts, &self.private, &self.archives, generation)?;
        root_matches(&self.evidence.plan, &current, generation)?;
        if command.command_type == core::CLOSE_COMMAND {
            return close_transition(command, reader, &self.private, &self.evidence.plan, None);
        }
        // Reserve all preexisting NewLifecycle charge once. A concurrent first
        // publication cannot become unaccounted capacity between proof/commit.
        if reader.entity(&core::usage_key(&self.evidence.plan.guard_identity_sha256))?.is_none()
            && self.evidence.plan.baseline_charged != limits(current.provider_private.new_lifecycle_charged) {
            return Err(conflict("provider storage initial guard charge changed"));
        }
        instruments(&self.evidence.plan, &self.artifacts)?;
        core::decide(command, reader, &self.evidence)
    }
}

impl Store {
    /// Idempotent endpoint lookup without reconstructing current allocation CAS
    /// or performing a preparation write. Selection changes cannot reuse an ID.
    pub fn provider_storage_receipt(&self, command_id:&str, execution_ids:&[String]) -> Result<Option<Receipt>,LabError> {
        Ok(self.provider_storage_retained(command_id,execution_ids)?.map(|(_,receipt)|receipt))
    }
    /// The request hash in a receipt covers this exact server-derived Envelope,
    /// not the smaller selector body received by the authenticated HTTP route.
    pub fn provider_storage_retained_command(&self, command_id:&str, execution_ids:&[String]) -> Result<Option<Envelope>,LabError> {
        Ok(self.provider_storage_retained(command_id,execution_ids)?.map(|(command,_)|command))
    }
    fn provider_storage_retained(&self, command_id:&str, execution_ids:&[String]) -> Result<Option<(Envelope,Receipt)>,LabError> {
        lab_core::validate_id(command_id)?;
        if execution_ids.is_empty() || execution_ids.len()>core::MAX_ENTRIES { return Err(invalid("provider storage selected execution bound")); }
        let mut ids=execution_ids.to_vec();
        for id in &ids { lab_core::validate_id(id)?; }
        ids.sort();
        if ids.windows(2).any(|pair|pair[0]==pair[1]) { return Err(invalid("duplicate provider storage execution")); }
        let Some(receipt)=self.receipt(command_id)? else { return Ok(None); };
        let raw:String=self.connection.query_row(
            "SELECT event_json FROM events WHERE command_id=?1 AND sequence=?2 AND length(event_json)<=1048576",
            rusqlite::params![command_id,crate::integer(receipt.sequence)?],|row|row.get(0)).map_err(storage)?;
        let event:crate::Event=serde_json::from_value(lab_core::decode_record_json(raw.as_bytes())?).map_err(storage)?;
        if event.command.command_type!=core::COMMAND || event.command.command_id!=command_id
            || event.request_hash!=receipt.request_hash || request_hash(&event.command)?!=receipt.request_hash
            || crate::event_hash(raw.as_bytes())!=receipt.head || event.sequence!=receipt.sequence {
            return Err(conflict("provider storage command identity already belongs to different work"));
        }
        let request=core::request(&event.command)?;
        let plan=load_plan(&self.private_archives,&request.plan_sha256)?;
        if plan.entries.iter().map(|e|e.execution_id.clone()).collect::<Vec<_>>()!=ids {
            return Err(conflict("provider storage command selection changed"));
        }
        Ok(Some((event.command,receipt)))
    }
    /// Captures finite already-reserved, already-owned provider requests. This
    /// publishes only a bounded private plan; execute_provider_storage commits
    /// its cumulative reservation before any consumed-start callback can run.
    pub fn prepare_provider_storage(&self, command_id: &str, execution_ids: &[String]) -> Result<VerifiedProviderStorageCommand, LabError> {
        lab_core::validate_id(command_id)?;
        if execution_ids.is_empty() || execution_ids.len() > core::MAX_ENTRIES {
            return Err(invalid("provider storage selected execution bound"));
        }
        let generation = self.info()?.generation;
        let status = self.canonical_storage_status()?;
        let reader = SqlReader(&self.connection);
        let guard = status.provider_private.stable_identity_sha256.clone();
        let prior = self.entity(&core::usage_key(&guard))?;
        let baseline_charged = match prior {
            Some(e) => serde_json::from_value::<core::Usage>(e.data).map_err(storage)?.baseline_charged,
            None => limits(status.provider_private.new_lifecycle_charged),
        };
        let mut entries = execution_ids.iter().map(|id| core::entry(&reader,id,true)).collect::<Result<Vec<_>,_>>()?;
        entries.sort_by(|a,b| a.execution_id.cmp(&b.execution_id));
        let plan = core::Plan { schema_version:2, publication_profile:Some(core::PUBLICATION_PROFILE_V2.into()), authority_generation:generation.clone(),
            canonical_plan_sha256:status.plan_sha256.clone(), guard_identity_sha256:guard.clone(),
            pool:limits(status.provider_private.plan.new_lifecycle_growth), tiny_reserved:limits(status.tiny_reserved.provider_private),
            baseline_charged, entries };
        core::validate_plan(&plan)?;
        instruments(&plan, &self.artifacts)?;
        let sha = core::plan_digest(&plan)?;
        let mut preconditions = BTreeMap::new();
        let mut keys = vec![format!("provider_storage_plan:{sha}"),core::usage_key(&guard)];
        for e in &plan.entries {
            keys.extend([core::allocation_key(&e.execution_id), format!("execution:{}",e.execution_id),
                format!("attempt:{}",e.attempt_id), format!("investigator_request:{}",e.execution_id),
                format!("investigator_session:{}",e.investigator_id)]);
        }
        for k in keys { preconditions.insert(k.clone(), self.entity(&k)?.map_or(0,|e|e.version)); }
        let command = Envelope { schema_version:2, command_id:command_id.into(), expected_head:None,
            preconditions, command_type:core::COMMAND.into(), payload:serde_json::json!({"plan_sha256":sha}) };
        let evidence = core::Evidence { plan };
        // Refuse duplicate allocation/exhaustion before any preparation write.
        core::decide(&command, &reader, &evidence)?;
        self.private_archives.put(&record(&evidence.plan)?).map_err(storage)?;
        Ok(VerifiedProviderStorageCommand { command, generation, private_root:self.private_artifacts.root().to_owned(),
            artifacts:self.artifacts.clone(), private:self.private_artifacts.clone(), archives:self.private_archives.clone(), evidence })
    }
    pub fn execute_provider_storage(&mut self, verified: VerifiedProviderStorageCommand) -> Result<Receipt, LabError> {
        self.commit_provider_storage(&verified)
    }

    /// Explicit paused maintenance under the Store writer lock. Recheck the
    /// journal inside the transaction and reject any outstanding publisher.
    pub fn commit_provider_storage_close(&mut self, command: &Envelope) -> Result<Receipt, LabError> {
        if command.command_type != core::CLOSE_COMMAND {
            return Err(invalid("not a provider storage close command"));
        }
        let request: core::CloseRequest = serde_json::from_value(command.payload.clone()).map_err(storage)?;
        let allocation = retained_allocation(&SqlReader(&self.connection), &request.execution_id)?;
        let plan = load_plan(&self.private_archives, &allocation.plan_sha256)?;
        let verified = VerifiedProviderStorageCommand {
            command: command.clone(), generation: self.info()?.generation,
            private_root: self.private_artifacts.root().to_owned(),
            artifacts: self.artifacts.clone(), private: self.private_artifacts.clone(),
            archives: self.private_archives.clone(), evidence: core::Evidence { plan },
        };
        self.commit_provider_storage(&verified)
    }

    /// Construct the compare-and-swap command from retained state and the
    /// guarded publication journal. This preview cannot commit or fence.
    pub fn preview_provider_storage_close(
        &self, command_id: &str, execution_id: &str,
    ) -> Result<Envelope, LabError> {
        lab_core::validate_id(command_id)?;
        lab_core::validate_id(execution_id)?;
        let publisher = self.provider_publication(execution_id, true)?
            .ok_or_else(|| conflict("provider storage publisher unavailable"))?;
        let allocation = &publisher.allocation;
        let charged = limits(publisher.private.protected_publication_charged_v2(&publisher.binding).map_err(storage)?);
        let reader = SqlReader(&self.connection);
        let (attempt_entity, attempt) = lab_core::execution::attempt(&reader, &allocation.entry.attempt_id)?;
        let collection_id = attempt.collection_id.as_deref()
            .ok_or_else(|| conflict("provider storage close lacks a retained outcome"))?;
        let outcome_key = if attempt.status == lab_core::execution::AttemptStatus::CancelledUnsent {
            format!("provider_unsent:{collection_id}")
        } else {
            lab_core::provider::collection(&reader, collection_id)?.0.key
        };
        let mut preconditions = BTreeMap::new();
        for key in [
            core::allocation_key(execution_id), core::usage_key(&allocation.guard_identity_sha256),
            format!("execution:{execution_id}"), attempt_entity.key, core::closure_key(execution_id),
            "lab:control".into(), "resource_capacity:investigator".into(), outcome_key,
        ] {
            preconditions.insert(key.clone(), reader.entity(&key)?.map_or(0, |row| row.version));
        }
        let command = Envelope {
            schema_version: 2, command_id: command_id.into(), expected_head: None, preconditions,
            command_type: core::CLOSE_COMMAND.into(),
            payload: serde_json::json!({"execution_id": execution_id, "charged": charged}),
        };
        core::close_terminal(&command, &reader, charged)?;
        Ok(command)
    }

    /// No new storage allowance is constructed here. This only reopens the same
    /// immutable allocation; modes, funding and send permission remain separate.
    pub(crate) fn provider_publication(&self, execution_id: &str, required_for_live: bool) -> Result<Option<ProviderPublisher>, LabError> {
        let installed = self.private_artifacts.partitioned_publication_status_if_installed().map_err(storage)?;
        if installed.is_none() {
            if required_for_live { return Err(conflict("live provider requires protected storage provision")); }
            return Ok(None);
        }
        let reader = SqlReader(&self.connection);
        if reader.entity(&core::closure_key(execution_id))?.is_some() {
            return Err(conflict("provider storage allocation is closed"));
        }
        let row = required(&reader, &core::allocation_key(execution_id))?;
        let allocation: core::Allocation = serde_json::from_value(row.data.clone()).map_err(storage)?;
        let generation = self.info()?.generation;
        let plan = load_plan(&self.private_archives, &allocation.plan_sha256)?;
        let current = self.canonical_storage_status()?;
        root_matches(&plan, &current, &generation)?;
        if row.version != 1 || allocation.authority_generation != generation
            || allocation.canonical_plan_sha256 != plan.canonical_plan_sha256
            || allocation.guard_identity_sha256 != plan.guard_identity_sha256
            || allocation.publication_profile != plan.publication_profile
            || allocation.maximum != plan.per_execution()?
            || allocation.entry != core::entry(&reader,execution_id,false)?
            || !plan.entries.contains(&allocation.entry) {
            return Err(conflict("provider storage allocation does not bind the reserved execution"));
        }
        let stored = required(&reader,&format!("provider_storage_plan:{}",allocation.plan_sha256))?;
        if stored.version != 1 || serde_json::from_value::<core::Plan>(stored.data).map_err(storage)? != plan {
            return Err(conflict("provider storage plan was not committed"));
        }
        let usage_row = required(&reader,&core::usage_key(&plan.guard_identity_sha256))?;
        let usage: core::Usage = serde_json::from_value(usage_row.data).map_err(storage)?;
        if usage.authority_generation != generation || usage.canonical_plan_sha256 != plan.canonical_plan_sha256
            || usage.guard_identity_sha256 != plan.guard_identity_sha256 || usage.pool != plan.pool
            || usage.tiny_reserved != plan.tiny_reserved || usage.baseline_charged != plan.baseline_charged
            || !usage.reserved.contains(allocation.maximum)
            || !usage.pool.contains(usage.baseline_charged.checked_add(usage.tiny_reserved)?.checked_add(usage.reserved)?) {
            return Err(conflict("provider storage cumulative allocation differs"));
        }
        let binding = allocation_binding(&self.private_artifacts, &allocation)?;
        Ok(Some(ProviderPublisher { private:self.private_artifacts.clone(), binding, allocation,
            _writer_lock: self._writer_lock.clone() }))
    }
}

/// This capability stays inside the consumed permit. Provider callbacks cannot
/// manufacture, serialize, clone or exchange a publication allowance.
pub(crate) struct ProviderPublisher {
    private: ArtifactStore,
    binding: BoundPublicationV2,
    allocation: core::Allocation,
    _writer_lock: std::sync::Arc<std::fs::File>,
}
impl ProviderPublisher {
    pub(crate) fn check_start_capacity(&self)->Result<(),LabError> {
        let remaining=self.private.protected_publication_remaining_v2(&self.binding).map_err(storage)?;
        if !limits(remaining).contains(self.allocation.maximum) {
            return Err(conflict("provider result capacity exhausted before start"));
        }
        Ok(())
    }
    pub(crate) fn check(&self, invocation:&crate::provider::ProviderInvocation, private:&ArtifactStore) -> Result<(),LabError> {
        let e:&core::Entry=&self.allocation.entry;
        let execution:lab_core::execution::ExecutionData=serde_json::from_value(invocation.ticket.execution.data.clone()).map_err(storage)?;
        if private.root()!=self.private.root() || invocation.ticket.authority_generation!=self.allocation.authority_generation
            || execution.execution_id!=e.execution_id || invocation.ticket.attempt_id!=e.attempt_id
            || execution.instrument_sha256!=e.instrument_sha256 || execution.request_sha256!=e.request_sha256
            || execution.specification_sha256!=e.specification_sha256
            || invocation.investigator_request.version!=e.investigator_request_version {
            return Err(conflict("provider result publisher differs from consumed owner"));
        }
        let status=private.partitioned_publication_status().map_err(storage)?;
        if status.stable_identity_sha256!=self.allocation.guard_identity_sha256 {
            return Err(conflict("provider result guard changed before callback"));
        }
        Ok(())
    }
    pub(crate) fn put(&self, bytes:&[u8])->Result<(),LabError> {
        self.private.put_bound_v2(bytes,&self.binding).map_err(storage)?;
        Ok(())
    }
}
pub(crate) fn before_callback(private:&ArtifactStore,publisher:Option<&ProviderPublisher>,invocation:&crate::provider::ProviderInvocation)->Result<(),LabError> {
    match publisher {
        Some(p)=>p.check(invocation,private),
        None=>{
            if private.partitioned_publication_status_if_installed().map_err(storage)?.is_some() {
                return Err(conflict("guarded provider callback requires retained allocation"));
            }
            Ok(())
        }
    }
}
pub(crate) fn publish(private:&ArtifactStore, publisher:Option<&ProviderPublisher>,bytes:&[u8])->Result<(),LabError> {
    match publisher {
        Some(p)=>p.put(bytes),
        None=>{
            if private.partitioned_publication_status_if_installed().map_err(storage)?.is_some() {
                return Err(conflict("guarded provider publication requires retained allocation"));
            }
            private.put(bytes).map_err(storage)?;
            Ok(())
        }
    }
}
pub(crate) fn replay(command:&Envelope, reader:&impl StateReader, artifacts:&ArtifactStore,
    private:&ArtifactStore, archives:&ArchiveStore,generation:&str,
    sealed: Option<&crate::canonical_storage::SealedStorage>)->Result<Transition,LabError> {
    if command.command_type == core::CLOSE_COMMAND {
        let request: core::CloseRequest = serde_json::from_value(command.payload.clone()).map_err(storage)?;
        let allocation = retained_allocation(reader, &request.execution_id)?;
        let plan = load_plan(archives, &allocation.plan_sha256)?;
        let current = crate::canonical_storage::replay_status(artifacts, private, archives, generation, &plan.canonical_plan_sha256, sealed)?;
        root_matches(&plan, &current, generation)?;
        return close_transition(command, reader, private, &plan, sealed.map(|storage| &storage.provider));
    }
    let request=core::request(command)?;
    let plan=load_plan(archives,&request.plan_sha256)?;
    let current=crate::canonical_storage::replay_status(artifacts,private,archives,generation,&plan.canonical_plan_sha256, sealed)?;
    root_matches(&plan,&current,generation)?;
    instruments(&plan,artifacts)?;
    core::decide(command,reader,&core::Evidence{plan})
}

fn retained_allocation(reader: &impl StateReader, execution_id: &str) -> Result<core::Allocation, LabError> {
    lab_core::validate_id(execution_id)?;
    let entity = required(reader, &core::allocation_key(execution_id))?;
    serde_json::from_value(entity.data).map_err(storage)
}

fn allocation_binding_digest(allocation: &core::Allocation) -> Result<String, LabError> {
    Ok(sagrada_lab::sha256(&record(&("provider_result_publication_v1", allocation))?))
}

fn allocation_binding(private: &ArtifactStore, allocation: &core::Allocation) -> Result<BoundPublicationV2, LabError> {
    let binding_sha = allocation_binding_digest(allocation)?;
    private.bind_protected_publication_v2(ProtectedPublicationPoolV2::NewLifecycle,
        &binding_sha, publication_limits(allocation.maximum)).map_err(storage)
}

fn close_transition(command: &Envelope, reader: &impl StateReader, private: &ArtifactStore,
    plan: &core::Plan, sealed: Option<&lab_artifacts::SealedPublicationJournal>) -> Result<Transition, LabError> {
    let request: core::CloseRequest = serde_json::from_value(command.payload.clone()).map_err(storage)?;
    let allocation = retained_allocation(reader, &request.execution_id)?;
    if allocation.plan_sha256 != core::plan_digest(plan)? || !plan.entries.contains(&allocation.entry)
        || allocation.maximum != plan.per_execution()?
        || allocation.guard_identity_sha256 != plan.guard_identity_sha256
        || allocation.canonical_plan_sha256 != plan.canonical_plan_sha256
        || allocation.authority_generation != plan.authority_generation
        || allocation.publication_profile != plan.publication_profile {
        return Err(conflict("provider storage close allocation differs from its plan"));
    }
    let charge = match sealed {
        Some(journal) => journal.charged(
            ProtectedPublicationPoolV2::NewLifecycle, &allocation_binding_digest(&allocation)?,
            publication_limits(allocation.maximum),
        ),
        None => private.protected_publication_charged_v2(&allocation_binding(private, &allocation)?),
    }.map_err(storage)?;
    let charged = limits(charge);
    core::close_terminal(command, reader, charged)
}
