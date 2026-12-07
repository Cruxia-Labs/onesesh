//! Retained fresh provider context. No credential, send, dispatch or input
//! acknowledgement capability is created by preparing a request.
use crate::{read_info, request_hash, storage, SqlReader, Store};
use lab_artifacts::ArtifactStore;
use lab_context::{Input, Material, SourceMessage};
use lab_core::{context as core, Entity, Envelope, LabError, StateReader};
use std::collections::BTreeSet;
use std::path::PathBuf;

pub struct ContextSnapshot {
    command: Envelope,
    generation: String,
    artifacts: ArtifactStore,
    bindings: core::Bindings,
    messages: Vec<SourceMessage>,
}

/// Only compilation from admitted current inputs constructs this capability.
pub struct VerifiedContextCommand {
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    evidence: core::VerifiedContextEvidence,
}

pub enum ContextAdmission {
    Retained(crate::Receipt),
    Pending(ContextSnapshot),
}

#[derive(Clone, Copy)]
pub(crate) enum ReadScope {
    Owner,
    Episode,
}

impl ReadScope {
    fn check<T>(self, result: Result<T, LabError>) -> Result<T, LabError> {
        match (self, result) {
            (Self::Episode, Err(LabError::Conflict(_))) =>
                Err(LabError::NotFound("episode context unavailable".into())),
            (_, result) => result,
        }
    }
}

pub struct ContextView {
    scope: ReadScope,
    pub entity: Entity,
    pub request_bytes: Vec<u8>,
    pub manifest_bytes: Vec<u8>,
}

impl ContextView {
    /// The final check uses the same visibility as the snapshot that authorized the read.
    pub fn recheck(&self, store: &Store) -> Result<(), LabError> {
        self.scope.check(store.recheck_context_view(&self.entity))
    }
}

pub struct ContextViewSnapshot {
    scope: ReadScope,
    entity: Entity,
    artifacts: ArtifactStore,
}

/// An immutable input snapshot for dependent command verification. Original
/// messages are captured while the store is read; body I/O and compilation are
/// deferred until the caller has released its coordinator lock.
pub(crate) struct RetainedContextSnapshot {
    data: core::ResearchContextData,
    messages: Vec<SourceMessage>,
}

impl RetainedContextSnapshot {
    pub(crate) fn capture(reader: &impl StateReader, entity: &Entity) -> Result<Self, LabError> {
        let data: core::ResearchContextData =
            serde_json::from_value(entity.data.clone()).map_err(storage)?;
        core::validate_context_access(reader, &data.bindings)?;
        lab_core::disclosure::require_disclosable(reader, &data.request_sha256)?;
        lab_core::disclosure::require_disclosable(reader, &data.manifest_sha256)?;
        if entity.key != format!("research_context:{}", data.policy.context_id)
            || data.compiler_version != lab_context::COMPILER_VERSION
            || data.status != "retained_unsent"
            || data.dispatch_authorized
            || data.delivery != "not_attempted"
        {
            return Err(storage(
                "retained context binding is not a prepared request",
            ));
        }
        let messages = messages(reader, &data.bindings)?;
        Ok(Self { data, messages })
    }

    pub(crate) fn verify(
        &self,
        artifacts: &ArtifactStore,
    ) -> Result<lab_context::Prepared, LabError> {
        // This envelope is used only to reuse the pure policy parser/compiler.
        // It is never submitted, persisted, or interpreted as a command receipt.
        let policy_envelope = Envelope {
            schema_version: 2,
            command_id: "retained-context-verification".into(),
            expected_head: None,
            preconditions: Default::default(),
            command_type: "context.retain".into(),
            payload: serde_json::to_value(&self.data.policy).map_err(storage)?,
        };
        let compiled = compile(
            &policy_envelope,
            &self.data.bindings,
            self.messages.clone(),
            artifacts,
        )?;
        if self.data.request_sha256 != compiled.request_sha256
            || self.data.manifest_sha256 != compiled.manifest_sha256
            || self.data.request_bytes != compiled.request_bytes.len() as u64
            || self.data.manifest_bytes != compiled.manifest_bytes.len() as u64
            || artifacts.read(&self.data.request_sha256).map_err(storage)? != compiled.request_bytes
            || artifacts
                .read(&self.data.manifest_sha256)
                .map_err(storage)?
                != compiled.manifest_bytes
        {
            return Err(storage(
                "retained context differs from its exact original compilation",
            ));
        }
        Ok(compiled)
    }
}

fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
pub(super) fn verify_director_sources(
    connection: &rusqlite::Connection,
    command: &Envelope,
    bindings: &core::Bindings,
) -> Result<(), LabError> {
    // Other policies retain their original admission and replay semantics.
    if command.payload["tool_policy"]["profile"] != lab_core::investigator_tools::director::PROFILE {
        return Ok(());
    }
    for selected in &bindings.messages {
        let (digest, length, insertion, _) =
            crate::message_topic::source(connection, &bindings.human_session_id, &selected.message_id)?;
        if digest != selected.sha256 || length as u64 != selected.source_bytes
            || insertion != selected.insertion_session_version || selected.version != 1 {
            return Err(storage("director source differs from the original message append"));
        }
    }
    Ok(())
}

fn messages(
    reader: &impl StateReader,
    bindings: &core::Bindings,
) -> Result<Vec<SourceMessage>, LabError> {
    bindings
        .messages
        .iter()
        .map(|binding| {
            let entity = reader
                .entity(&format!("message:{}", binding.message_id))?
                .ok_or_else(|| LabError::NotFound("context source message unavailable".into()))?;
            let text = entity
                .data
                .get("content")
                .and_then(|v| v.as_str())
                .ok_or_else(|| storage("context source message invalid"))?
                .to_owned();
            if sagrada_lab::sha256(text.as_bytes()) != binding.sha256
                || text.len() as u64 != binding.source_bytes
            {
                return Err(storage("context message identity mismatch"));
            }
            Ok(SourceMessage {
                message_id: binding.message_id.clone(),
                text,
            })
        })
        .collect()
}

fn compile(
    command: &Envelope,
    bindings: &core::Bindings,
    messages: Vec<SourceMessage>,
    artifacts: &ArtifactStore,
) -> Result<lab_context::Prepared, LabError> {
    let policy = core::request(command)?;
    let selected: BTreeSet<&str> = policy.ordered_ids.iter().map(String::as_str).collect();
    let mut inventory = Vec::new();
    for source in &bindings.inventory {
        let content =
            if selected.contains(source.id.as_str()) {
                let bytes = artifacts.read(&source.sha256).map_err(storage)?;
                Some(String::from_utf8(bytes).map_err(|_| {
                    invalid("selected original is not UTF-8; no implicit conversion")
                })?)
            } else {
                None
            };
        inventory.push(Material {
            id: source.id.clone(),
            group: serde_json::from_value(serde_json::Value::String(source.group.clone()))
                .map_err(storage)?,
            sha256: source.sha256.clone(),
            source_bytes: source.source_bytes,
            content,
        });
    }
    let input = Input {
        schema_version: 1,
        context_id: policy.context_id,
        route: policy.route,
        max_output_tokens: policy.max_output_tokens,
        max_source_bytes: policy.max_source_bytes,
        messages,
        inventory,
        ordered_ids: policy.ordered_ids,
        pinned_ids: policy.pinned_ids,
        excluded_ids: policy.excluded_ids,
        bindings: serde_json::to_value(bindings).map_err(storage)?,
        tool_policy: policy.tool_policy,
    };
    match policy.request_profile {
        None => lab_context::compile(input),
        Some(core::FreshRequestProfile::KimiSessionMaxPriceWebOffV2) => lab_context::compile_kimi_session_web_off_v2(input),
        Some(core::FreshRequestProfile::KimiSessionMaxPriceV1) => lab_context::compile_kimi_session_capped_v1(input),
        Some(core::FreshRequestProfile::KimiFirstTurnMaxPriceV1) => {
            lab_context::compile_kimi_capped_v1(input)
        }
    }
    .map_err(|_| invalid("context compilation rejected exact inputs or declared bounds"))
}

impl ContextSnapshot {
    /// Publication is immutable; a later stale-state rejection leaves unused
    /// objects, never an implicitly refreshed or delivered model request.
    pub fn compile(self) -> Result<VerifiedContextCommand, LabError> {
        let compiled = compile(
            &self.command,
            &self.bindings,
            self.messages,
            &self.artifacts,
        )?;
        let request = self
            .artifacts
            .put(&compiled.request_bytes)
            .map_err(storage)?;
        let manifest = self
            .artifacts
            .put(&compiled.manifest_bytes)
            .map_err(storage)?;
        if request.sha256 != compiled.request_sha256 || manifest.sha256 != compiled.manifest_sha256
        {
            return Err(storage("context publication identity mismatch"));
        }
        Ok(VerifiedContextCommand {
            command: self.command,
            generation: self.generation,
            artifact_root: self.artifacts.root().to_path_buf(),
            evidence: core::VerifiedContextEvidence {
                bindings: self.bindings,
                request_sha256: request.sha256,
                request_bytes: request.bytes,
                manifest_sha256: manifest.sha256,
                manifest_bytes: manifest.bytes,
                compiler_version: lab_context::COMPILER_VERSION.into(),
            },
        })
    }
}

impl ContextViewSnapshot {
    /// Owner inspector bytes only; this does not acknowledge provider delivery.
    pub fn read(self) -> Result<ContextView, LabError> {
        let data: core::ResearchContextData =
            serde_json::from_value(self.entity.data.clone()).map_err(storage)?;
        let request_bytes = self.artifacts.read(&data.request_sha256).map_err(storage)?;
        let manifest_bytes = self
            .artifacts
            .read(&data.manifest_sha256)
            .map_err(storage)?;
        if request_bytes.len() as u64 != data.request_bytes
            || manifest_bytes.len() as u64 != data.manifest_bytes
        {
            return Err(storage("retained context size mismatch"));
        }
        Ok(ContextView {
            scope: self.scope,
            entity: self.entity,
            request_bytes,
            manifest_bytes,
        })
    }
}

impl Store {
    pub fn context_admission(&self, command: &Envelope) -> Result<ContextAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        if !core::is_command(&command.command_type) {
            return Err(invalid("not a context command"));
        }
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? {
                return Err(LabError::Conflict(
                    "command ID already binds a different request".into(),
                ));
            }
            return Ok(ContextAdmission::Retained(receipt));
        }
        let info = self.info()?;
        if command
            .expected_head
            .as_ref()
            .is_some_and(|head| head != &info.head)
        {
            return Err(LabError::Conflict("expected head changed".into()));
        }
        let reader = SqlReader(&self.connection);
        let bindings = core::capture(command, &reader)?;
        verify_director_sources(&self.connection, command, &bindings)?;
        let messages = messages(&reader, &bindings)?;
        Ok(ContextAdmission::Pending(ContextSnapshot {
            command: command.clone(),
            generation: info.generation,
            artifacts: self.artifacts.clone(),
            bindings,
            messages,
        }))
    }

    pub fn execute_context(
        &mut self,
        verified: VerifiedContextCommand,
    ) -> Result<crate::Receipt, LabError> {
        if read_info(&self.connection)?.generation != verified.generation
            || self.artifacts.root() != verified.artifact_root
        {
            return Err(LabError::Conflict(
                "context capability belongs to another store".into(),
            ));
        }
        self.execute_bound(&verified.command, None, Some(&verified.evidence), None)
    }

    pub fn context_view(&self, id: &str) -> Result<ContextViewSnapshot, LabError> {
        lab_core::validate_id(id)?;
        let entity = self
            .entity(&format!("research_context:{id}"))?
            .ok_or_else(|| LabError::NotFound("retained context unavailable".into()))?;
        self.context_snapshot(entity, ReadScope::Owner)
    }

    pub(crate) fn context_snapshot(&self, entity: Entity, scope: ReadScope) -> Result<ContextViewSnapshot, LabError> {
        let data: core::ResearchContextData =
            serde_json::from_value(entity.data.clone()).map_err(storage)?;
        scope.check(self.check_context_access(&data))?;
        Ok(ContextViewSnapshot {
            scope,
            entity,
            artifacts: self.artifacts.clone(),
        })
    }

    pub(crate) fn check_context_access(&self, data: &core::ResearchContextData) -> Result<(), LabError> {
        core::validate_context_access(&SqlReader(&self.connection), &data.bindings)?;
        self.require_public_artifact(&data.request_sha256)?;
        self.require_public_artifact(&data.manifest_sha256)
    }

    pub fn recheck_context_view(&self, entity: &Entity) -> Result<(), LabError> {
        let id = entity
            .key
            .strip_prefix("research_context:")
            .ok_or_else(|| invalid("invalid context key"))?;
        let snapshot = self.context_view(id)?;
        if snapshot.entity != *entity {
            return Err(LabError::Conflict("retained context changed".into()));
        }
        Ok(())
    }
}

pub(crate) fn replay(
    command: &Envelope,
    writes: &[Entity],
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
) -> Result<lab_core::Transition, LabError> {
    let expected_key = format!("research_context:{}", core::request(command)?.context_id);
    if writes.is_empty()
        || writes.len() > 3
        || writes[0].key != expected_key
        || writes[0].kind != "research_context"
        || writes[1..]
            .iter()
            .any(|entity| entity.kind != "derived_artifact_requirements")
    {
        return Err(storage(
            "context event must contain one retained record and bounded provenance requirements",
        ));
    }
    let data: core::ResearchContextData =
        serde_json::from_value(writes[0].data.clone()).map_err(storage)?;
    core::validate_context_bindings_current(reader, &data.bindings)?;
    let messages = messages(reader, &data.bindings)?;
    let compiled = compile(command, &data.bindings, messages, artifacts)?;
    if artifacts.read(&compiled.request_sha256).map_err(storage)? != compiled.request_bytes
        || artifacts.read(&compiled.manifest_sha256).map_err(storage)? != compiled.manifest_bytes
    {
        return Err(storage("retained context compilation mismatch"));
    }
    let evidence = core::VerifiedContextEvidence {
        bindings: data.bindings,
        request_sha256: compiled.request_sha256,
        request_bytes: compiled.request_bytes.len() as u64,
        manifest_sha256: compiled.manifest_sha256,
        manifest_bytes: compiled.manifest_bytes.len() as u64,
        compiler_version: lab_context::COMPILER_VERSION.into(),
    };
    core::decide(command, reader, &evidence)
}
