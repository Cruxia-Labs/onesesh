//! Durable scientific record verification. Exact original documents and shared
//! reassessment artifacts are retained before a single authoritative commit.
use crate::{read_info, request_hash, storage, SqlReader, Store};
use lab_artifacts::ArtifactStore;
use lab_core::{records as core, Envelope, LabError, StateReader};
use serde::{de::DeserializeOwned, Serialize};
use std::path::PathBuf;

pub enum RecordAdmission {
    Retained(crate::Receipt),
    Pending(RecordSnapshot),
}
pub struct RecordSnapshot {
    command: Envelope,
    generation: String,
    artifacts: ArtifactStore,
    snapshot: core::Snapshot,
}
/// Only owned byte verification and the common scientific library can construct
/// this capability. No caller-supplied verdict or report is accepted.
pub struct VerifiedRecordCommand {
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    evidence: core::Evidence,
}
#[derive(Serialize)]
pub struct RecordView {
    pub record: lab_core::Entity,
    pub review_state: lab_core::Entity,
    pub document_json: String,
}
fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn require(ok: bool, message: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(invalid(message))
    }
}
fn identity(bytes: &[u8]) -> lab_core::models::ArtifactIdentity {
    lab_core::models::ArtifactIdentity {
        sha256: sagrada_lab::sha256(bytes),
        size_bytes: bytes.len() as u64,
    }
}
fn document<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, LabError> {
    require(
        !bytes.is_empty() && bytes.len() <= core::MAX_DOCUMENT_BYTES,
        "record document byte bound",
    )?;
    let value = lab_core::decode_record_json(bytes)?;
    let typed: T = serde_json::from_value(value)
        .map_err(|_| invalid("record document fields or types differ"))?;
    let encoded =
        lab_core::canonical_record_bytes(&serde_json::to_value(&typed).map_err(storage)?)?;
    require(
        encoded == bytes,
        "record document is not canonical or contains unrecognized fields",
    )?;
    Ok(typed)
}
fn publish(
    artifacts: &ArtifactStore,
    bytes: &[u8],
    write: bool,
) -> Result<lab_core::models::ArtifactIdentity, LabError> {
    let reference = identity(bytes);
    if write {
        let retained = artifacts.put(bytes).map_err(storage)?;
        require(
            retained.sha256 == reference.sha256 && retained.bytes == reference.size_bytes,
            "scientific record publication differs",
        )?;
    } else {
        require(
            artifacts.read(&reference.sha256).map_err(storage)? == bytes,
            "retained reassessment artifact differs",
        )?;
    }
    Ok(reference)
}
fn shared_kind(kind: core::DependencyKind) -> sagrada_lab::DependencyKind {
    match kind {
        core::DependencyKind::MechanicallyCaptured => {
            sagrada_lab::DependencyKind::MechanicallyCaptured
        }
        core::DependencyKind::Declared => sagrada_lab::DependencyKind::Declared,
        core::DependencyKind::Inferred => sagrada_lab::DependencyKind::Inferred,
        core::DependencyKind::Unknown => sagrada_lab::DependencyKind::Unknown,
    }
}
fn core_kind(kind: sagrada_lab::DependencyKind) -> core::DependencyKind {
    match kind {
        sagrada_lab::DependencyKind::MechanicallyCaptured => {
            core::DependencyKind::MechanicallyCaptured
        }
        sagrada_lab::DependencyKind::Declared => core::DependencyKind::Declared,
        sagrada_lab::DependencyKind::Inferred => core::DependencyKind::Inferred,
        sagrada_lab::DependencyKind::Unknown => core::DependencyKind::Unknown,
    }
}
fn verify_sources(
    snapshot: &core::Snapshot,
    record: &core::RecordDocument,
    artifacts: &ArtifactStore,
) -> Result<(), LabError> {
    for source in &record.sources {
        match source {
            core::Source::Artifact { grant_id } => {
                let (_, grant) = lab_core::science::scientific_grant(snapshot, grant_id)?;
                require(
                    artifacts
                        .read(&grant.artifact_sha256)
                        .map_err(storage)?
                        .len() as u64
                        == grant.size_bytes,
                    "record source size differs",
                )?;
            }
            core::Source::AcceptedEvaluation { evaluation_id, .. } => {
                let entity = snapshot
                    .entity(&format!("accepted_evaluation:{evaluation_id}"))?
                    .ok_or_else(|| invalid("accepted source missing"))?;
                let accepted: lab_core::evaluation::AcceptedEvaluationData =
                    serde_json::from_value(entity.data).map_err(storage)?;
                lab_core::evaluation::validate_accepted(&accepted)?;
                require(
                    artifacts
                        .read(&accepted.report.sha256)
                        .map_err(storage)?
                        .len() as u64
                        == accepted.report.size_bytes,
                    "accepted evaluation report changed",
                )?;
            }
            core::Source::NativeConcept {
                preparation_id,
                concept_id,
                ..
            } => {
                let (_, prep) =
                    lab_core::science::scientific_preparation(snapshot, preparation_id)?;
                let history = artifacts
                    .read(
                        prep.result_history_sha256
                            .as_deref()
                            .ok_or_else(|| invalid("native activated history missing"))?,
                    )
                    .map_err(storage)?;
                let state = sagrada_lab::reconstruct(&history)
                    .map_err(|_| invalid("native record source verification failed"))?;
                require(
                    state
                        .concepts
                        .keys()
                        .any(|id| id.to_string() == *concept_id),
                    "native concept is absent from exact activated history",
                )?;
            }
        }
    }
    Ok(())
}
fn derive(
    command: &Envelope,
    snapshot: core::Snapshot,
    artifacts: &ArtifactStore,
    write: bool,
) -> Result<core::Evidence, LabError> {
    let (kind_hash, is_record, is_review) = match core::parse(command)? {
        core::Command::Publish(p) => (p.document_sha256, true, false),
        core::Command::Reassess(p) => (p.reason_sha256, false, false),
        core::Command::Review(p) => (p.decision_sha256, false, true),
    };
    lab_core::disclosure::require_disclosable(&snapshot, &kind_hash)?;
    let bytes = artifacts.read(&kind_hash).map_err(storage)?;
    require(
        !bytes.is_empty() && bytes.len() <= core::MAX_DOCUMENT_BYTES,
        "scientific record input byte bound",
    )?;
    let record: Option<core::RecordDocument> = if is_record {
        Some(document(&bytes)?)
    } else {
        None
    };
    let decision: Option<core::ReviewDecision> = if is_review {
        Some(document(&bytes)?)
    } else {
        None
    };
    let plan = core::plan(
        command,
        &snapshot,
        record.as_ref(),
        decision.as_ref(),
        bytes.len() as u64,
    )?;
    if let Some(record) = &record {
        verify_sources(&snapshot, record, artifacts)?;
    }
    // Complete inherited/publication and decision grant bytes are checked. The
    // old graph's content is not read merely to flag metadata after revocation.
    let grants = plan
        .publication
        .as_ref()
        .map(|r| &r.grant_bindings)
        .unwrap_or(&plan.grants);
    for bound in grants {
        let (_, grant) = lab_core::science::scientific_grant(&snapshot, &bound.grant_id)?;
        require(
            artifacts
                .read(&bound.artifact_sha256)
                .map_err(storage)?
                .len() as u64
                == grant.size_bytes,
            "record grant body differs",
        )?;
    }
    let assessment = if plan.assessment_id.is_some() {
        let rows = core::graph(&snapshot, &plan)?;
        let request = sagrada_lab::ReassessmentRequest {
            schema_version: 1,
            records: rows
                .iter()
                .map(|(record, prior)| sagrada_lab::ClaimRecord {
                    id: record.record_id.clone(),
                    content_sha256: record.document.sha256.clone(),
                    dependencies: record
                        .dependencies
                        .iter()
                        .map(|d| sagrada_lab::ClaimDependency {
                            record_id: d.record_id.clone(),
                            kind: shared_kind(d.kind),
                        })
                        .collect(),
                    needs_reassessment: *prior,
                })
                .collect(),
            changed_record_ids: plan.changed_record_ids.clone(),
        };
        let input = sagrada_lab::encode_reassessment_request(&request)
            .map_err(|_| invalid("record reassessment input rejected"))?;
        let report = sagrada_lab::reassessment(&request)
            .map_err(|_| invalid("shared scientific reassessment rejected"))?;
        let output = sagrada_lab::encode_reassessment_report(&report)
            .map_err(|_| invalid("record reassessment output rejected"))?;
        require(
            report.input_sha256 == sagrada_lab::sha256(&input),
            "reassessment input identity differs",
        )?;
        Some(core::AssessmentEvidence {
            input: publish(artifacts, &input, write)?,
            report: publish(artifacts, &output, write)?,
            semantics_version: report.semantics_version,
            affected: report
                .affected
                .into_iter()
                .map(|a| core::Affected {
                    record_id: a.record_id,
                    prior_needs_reassessment: a.prior_needs_reassessment,
                    status: a.status,
                    reasons: a
                        .reasons
                        .into_iter()
                        .map(|r| core::Reason {
                            changed_record_id: r.changed_record_id,
                            via_record_id: r.via_record_id,
                            dependency_kind: core_kind(r.dependency_kind),
                        })
                        .collect(),
                })
                .collect(),
            unchanged_record_ids: report.unchanged_record_ids,
        })
    } else {
        None
    };
    Ok(core::Evidence {
        snapshot,
        plan,
        document: record,
        decision,
        assessment,
    })
}
impl RecordSnapshot {
    pub fn verify(self) -> Result<VerifiedRecordCommand, LabError> {
        let evidence = derive(&self.command, self.snapshot, &self.artifacts, true)?;
        Ok(VerifiedRecordCommand {
            command: self.command,
            generation: self.generation,
            artifact_root: self.artifacts.root().to_path_buf(),
            evidence,
        })
    }
}
impl Store {
    pub fn record_admission(&self, command: &Envelope) -> Result<RecordAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        core::validate(command)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? {
                return Err(LabError::Conflict(
                    "command ID already binds a different request".into(),
                ));
            }
            return Ok(RecordAdmission::Retained(receipt));
        }
        let info = self.info()?;
        if command
            .expected_head
            .as_ref()
            .is_some_and(|head| head != &info.head)
        {
            return Err(LabError::Conflict("expected head changed".into()));
        }
        let snapshot = core::snapshot(command, &SqlReader(&self.connection))?;
        Ok(RecordAdmission::Pending(RecordSnapshot {
            command: command.clone(),
            generation: info.generation,
            artifacts: self.artifacts.clone(),
            snapshot,
        }))
    }
    pub fn execute_record(
        &mut self,
        verified: VerifiedRecordCommand,
    ) -> Result<crate::Receipt, LabError> {
        if read_info(&self.connection)?.generation != verified.generation
            || self.artifacts.root() != verified.artifact_root
        {
            return Err(LabError::Conflict(
                "record capability belongs to another store".into(),
            ));
        }
        self.execute_record_bound(&verified.command, &verified.evidence)
    }
    /// Read-only content access. Metadata remains separately readable even when
    /// a source grant is revoked; no pending review is resolved by this read.
    pub fn record_view(&self, record_id: &str) -> Result<RecordView, LabError> {
        self.read_record_view(record_id, None)
    }

    fn read_record_view(&self, record_id: &str, investigation: Option<&str>) -> Result<RecordView, LabError> {
        let (entity, record) =
            core::current_record_access(&SqlReader(&self.connection), record_id)?;
        if investigation.is_some_and(|scope| scope != record.investigation_id) {
            return Err(LabError::Storage("scientific registry ownership differs".into()));
        }
        let raw = self
            .artifacts
            .read(&record.document.sha256)
            .map_err(storage)?;
        require(
            raw.len() as u64 == record.document.size_bytes,
            "retained record size differs",
        )?;
        let _: core::RecordDocument = document(&raw)?;
        let (after, _) = core::current_record_access(&SqlReader(&self.connection), record_id)?;
        if after != entity {
            return Err(LabError::Conflict("record changed during read".into()));
        }
        let review_state = self
            .entity(&format!("scientific_review_state:{record_id}"))?
            .ok_or_else(|| invalid("record review state missing"))?;
        Ok(RecordView {
            record: entity,
            review_state,
            document_json: String::from_utf8(raw)
                .map_err(|_| invalid("record document is not UTF-8"))?,
        })
    }

    fn record_scope(&self, generation: &str, expected_head: Option<&str>, session: &str, investigation: &str)
        -> Result<(crate::StoreInfo, core::RegistryData), LabError>
    {
        lab_core::validate_id(generation)?;
        let info = self.info()?;
        if info.generation != generation {
            return Err(LabError::Conflict("different episode authority generation".into()));
        }
        if let Some(head) = expected_head {
            lab_core::validate_digest(head)?;
            if info.head != head {
                return Err(LabError::Conflict("episode record snapshot changed".into()));
            }
        }
        let registry = lab_core::episode::record_registry(&SqlReader(&self.connection), session, investigation)?;
        Ok((info, registry))
    }

    pub fn episode_records(&self, generation: &str, session: &str, investigation: &str,
        offset: usize, limit: usize, expected_head: Option<&str>) -> Result<serde_json::Value, LabError>
    {
        if !(1..=32).contains(&limit) || offset > core::MAX_RECORDS || (offset > 0 && expected_head.is_none()) {
            return Err(invalid("invalid episode record page or missing expected head"));
        }
        let (info, registry) = self.record_scope(generation, expected_head, session, investigation)?;
        let total = registry.record_ids.len();
        if offset > total {
            return Err(invalid("episode record offset outside registry"));
        }
        let end = (offset + limit).min(total);
        let reader = SqlReader(&self.connection);
        let mut items = Vec::with_capacity(end - offset);
        for id in &registry.record_ids[offset..end] {
            let item = match core::current_record_access(&reader, id) {
                Ok((_, record)) if record.investigation_id == investigation =>
                    serde_json::json!({"accessible":true,"record_id":id,"kind":record.kind}),
                Ok(_) => return Err(LabError::Storage("scientific registry ownership differs".into())),
                Err(LabError::Conflict(_)) => serde_json::json!({"accessible":false}),
                Err(LabError::NotFound(_)) => return Err(LabError::Storage("scientific registry binding missing".into())),
                Err(error) => return Err(error),
            };
            items.push(item);
        }
        Ok(serde_json::json!({"schema":"episode-records/1","generation":info.generation,"head":info.head,
            "session_id":session,"investigation_id":investigation,"read_only":true,"offset":offset,"limit":limit,
            "total_slots":total,"items":items,"next_offset":(end < total).then_some(end)}))
    }

    pub fn episode_record(&self, generation: &str, session: &str, investigation: &str,
        record_id: &str, expected_head: Option<&str>) -> Result<RecordView, LabError>
    {
        lab_core::validate_id(record_id)?;
        let (_, registry) = self.record_scope(generation, expected_head, session, investigation)?;
        let unavailable = || LabError::NotFound("episode record unavailable".into());
        if registry.record_ids.binary_search_by(|id| id.as_str().cmp(record_id)).is_err() {
            return Err(unavailable());
        }
        self.read_record_view(record_id, Some(investigation)).map_err(|error| match error {
            LabError::Conflict(_) | LabError::NotFound(_) => unavailable(),
            other => other,
        })
    }

    pub fn episode_open_review(&self, generation: &str, session: &str, investigation: &str,
        record_id: &str, review_id: &str, expected_head: &str) -> Result<serde_json::Value, LabError>
    {
        lab_core::validate_id(record_id)?;
        lab_core::validate_id(review_id)?;
        let (info, registry) = self.record_scope(generation, Some(expected_head), session, investigation)?;
        let details = core::current_open_review(&SqlReader(&self.connection), &registry,
            record_id, review_id).map_err(|error| match error {
                LabError::Conflict(_) | LabError::NotFound(_) => LabError::NotFound("episode review unavailable".into()),
                other => other,
            })?;
        Ok(serde_json::json!({"schema":"episode-open-review/1","read_only":true,"generation":info.generation,
            "head":info.head,"session_id":session,"investigation_id":investigation,"record_id":record_id,
            "review_id":review_id,"assessment_id":details.review.assessment_id,"reasons":details.review.reasons,
            "reason_source":details.reason_source,"trigger_record_id":details.trigger_record_id}))
    }
}
pub(crate) fn replay(
    command: &Envelope,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
) -> Result<lab_core::Transition, LabError> {
    let snapshot = core::snapshot(command, reader)?;
    let evidence = derive(command, snapshot, artifacts, false)?;
    core::decide(command, reader, &evidence)
}
