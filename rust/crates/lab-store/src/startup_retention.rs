//! Closed, pre-listener custody for startup failures. Preparation is a truthful
//! headroom check under the exclusive startup publication interval, not a disk
//! reservation, execution grant, financial authority or emergency capacity.
use crate::{read_info, SqlReader, Store, StoreInfo, Receipt};
use lab_artifacts::{ArchiveStore, PartitionedPublicationStatusV2};
use lab_core::{startup_retention as core, Envelope, LabError, StateReader, Transition};
use rusqlite::{Connection, OptionalExtension};
use serde_json::json;
use std::{cell::RefCell, collections::BTreeMap, fs::File, os::unix::fs::MetadataExt, path::PathBuf};

fn refused(code: &'static str) -> LabError { LabError::Invalid(code.into()) }
fn record<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value)
        .map_err(|_| refused("startup custody metadata encoding refused"))?)
}

/// Borrowed originals. The closed names permit custody only, not an assertion
/// that arbitrary caller bytes are authentic source observations.
pub struct StartupFailurePart<'a> { name: &'a str, bytes: &'a [u8] }
impl<'a> StartupFailurePart<'a> {
    pub fn new(name: &'a str, bytes: &'a [u8]) -> Result<Self, LabError> {
        if !core::allowed_name(name) || bytes.is_empty() || bytes.len() as u64 > core::MAX_PART_BYTES {
            return Err(refused("startup custody part refused"));
        }
        Ok(Self { name, bytes })
    }
}

/// Sanitized metadata, never original bodies, filesystem paths or SQL errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicationState { NotAttempted, Published, PublicationUncertain, VerificationFailed }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicationMetadata {
    pub name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub state: PublicationState,
}
struct Progress {
    fingerprint: String,
    command: Option<Envelope>,
    publications: Vec<PublicationMetadata>,
    commit_attempted: bool,
    commit_verified: bool,
}

/// Opaque process-local preflight. It retains the original writer-lock custody
/// so a different Store opening cannot silently reuse this startup interval.
/// No serialization, cloning or receipt-to-preflight reconstruction exists.
pub struct StartupFailureRetention {
    generation: String,
    observed_head: String,
    observed_sequence: u64,
    archive_root: PathBuf,
    archive_status: PartitionedPublicationStatusV2,
    writer_device: u64,
    writer_inode: u64,
    _writer_lock: File,
    progress: RefCell<Option<Progress>>,
}
pub struct StartupFailureRetained {
    receipt: Receipt,
    manifest: core::ArchiveReference,
    parts: Vec<core::PartReference>,
}
impl std::fmt::Debug for StartupFailureRetained {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartupFailureRetained")
            .field("manifest_sha256", &self.manifest.sha256)
            .field("retained_parts", &self.parts.len()).finish()
    }
}
impl StartupFailureRetained {
    pub fn receipt(&self) -> &Receipt { &self.receipt }
    pub fn manifest(&self) -> &core::ArchiveReference { &self.manifest }
    pub fn parts(&self) -> &[core::PartReference] { &self.parts }
}

/// A publication/commit error retains only bounded reconciliation metadata.
/// A known published part is distinct from a fully classified canonical record.
pub struct StartupFailureRetentionError {
    code: &'static str,
    publications: Vec<PublicationMetadata>,
    canonical_commit_uncertain: bool,
}
impl StartupFailureRetentionError {
    pub fn diagnostic_code(&self) -> &'static str { self.code }
    pub fn publication_metadata(&self) -> &[PublicationMetadata] { &self.publications }
    pub fn canonical_commit_uncertain(&self) -> bool { self.canonical_commit_uncertain }
}
impl std::fmt::Display for StartupFailureRetentionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "startup private custody refused ({})", self.code)
    }
}
impl std::fmt::Debug for StartupFailureRetentionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartupFailureRetentionError").field("diagnostic_code", &self.code)
            .field("canonical_commit_uncertain", &self.canonical_commit_uncertain).finish()
    }
}
impl std::error::Error for StartupFailureRetentionError {}
fn failure(sink: &StartupFailureRetention, code: &'static str) -> StartupFailureRetentionError {
    let progress = sink.progress.borrow();
    StartupFailureRetentionError { code,
        publications: progress.as_ref().map_or_else(Vec::new, |p| p.publications.clone()),
        canonical_commit_uncertain: progress.as_ref().is_some_and(|p| p.commit_attempted && !p.commit_verified),
    }
}

fn canonical_tip(connection: &Connection) -> Result<StoreInfo, LabError> {
    let info = read_info(connection).map_err(|_| refused("startup custody Store unavailable"))?;
    lab_core::validate_id(&info.generation)?;
    lab_core::validate_digest(&info.head)?;
    let head = if info.sequence == 0 { crate::genesis(&info.generation)? } else {
        connection.query_row("SELECT head FROM events WHERE sequence=?1", [crate::integer(info.sequence)?],
            |row| row.get::<_, String>(0)).optional()
            .map_err(|_| refused("startup custody tip unavailable"))?
            .ok_or_else(|| refused("startup custody tip missing"))?
    };
    if head != info.head { return Err(refused("startup custody tip differs")); }
    Ok(info)
}
fn headroom(status: &PartitionedPublicationStatusV2) -> Result<(), LabError> {
    // Each ordinary ArchiveStore::put precharges twice the payload and two
    // names. Include the custody manifest, which is always published last.
    let bytes = 2 * (core::MAX_TOTAL_BYTES + core::MAX_MANIFEST_BYTES);
    let files = 2 * (core::MAX_PARTS as u64 + 1);
    if status.plan.preparation_growth.maximum_payload_bytes
        .checked_sub(status.preparation_charged.maximum_payload_bytes).is_none_or(|n| n < bytes)
        || status.plan.preparation_growth.maximum_files
            .checked_sub(status.preparation_charged.maximum_files).is_none_or(|n| n < files) {
        return Err(refused("startup custody Preparation headroom inadequate"));
    }
    Ok(())
}
impl StartupFailureRetention {
    fn current_before_publication(&self, store: &Store) -> Result<(), LabError> {
        let info = canonical_tip(&store.connection)?;
        let lock = store._writer_lock.metadata()
            .map_err(|_| refused("startup custody writer identity unavailable"))?;
        let status = store.private_archives.partitioned_publication_status()
            .map_err(|_| refused("startup custody guard unavailable"))?;
        if info.generation != self.generation || info.sequence < self.observed_sequence
            || store.private_archives.root() != self.archive_root
            || lock.dev() != self.writer_device || lock.ino() != self.writer_inode
            || status != self.archive_status {
            return Err(refused("startup custody preparation changed"));
        }
        headroom(&status)
    }
}

impl Store {
    /// Call before SDK acquisition, under the sole Store/exclusive pre-listener
    /// publication interval. This performs no writes or history-wide scan.
    pub fn prepare_startup_failure_retention(&self) -> Result<StartupFailureRetention, LabError> {
        let before = canonical_tip(&self.connection)?;
        let archive_status = self.private_archives.partitioned_publication_status()
            .map_err(|_| refused("startup custody requires installed V2 archive guard"))?;
        headroom(&archive_status)?;
        let lock = self._writer_lock.metadata()
            .map_err(|_| refused("startup custody writer identity unavailable"))?;
        let held = self._writer_lock.try_clone()
            .map_err(|_| refused("startup custody writer custody unavailable"))?;
        if before != canonical_tip(&self.connection)? {
            return Err(refused("startup custody Store changed during preparation"));
        }
        Ok(StartupFailureRetention { generation: before.generation, observed_head: before.head,
            observed_sequence: before.sequence, archive_root: self.private_archives.root().to_owned(),
            archive_status, writer_device: lock.dev(), writer_inode: lock.ino(),
            _writer_lock: held, progress: RefCell::new(None) })
    }

    /// One publication attempt only. An identical successful repeat reads the
    /// retained receipt/closure; any partial/uncertain attempt refuses resend.
    /// Filesystem publication and original verification precede the short SQL
    /// transaction. No manager, provider or numerical action occurs here.
    pub fn retain_startup_failure(&mut self, sink: &StartupFailureRetention,
        stage: &str, parts: &[StartupFailurePart<'_>])
        -> Result<StartupFailureRetained, StartupFailureRetentionError> {
        let retained = build_retained(sink, stage, parts)
            .map_err(|_| failure(sink, "invalid_parts_or_stage"))?;
        let manifest_bytes = record(&retained.document)
            .map_err(|_| failure(sink, "invalid_manifest"))?;
        let fingerprint = retained.manifest.sha256.clone();
        {
            let progress = sink.progress.borrow();
            if let Some(previous) = progress.as_ref() {
                if previous.fingerprint != fingerprint {
                    return Err(failure(sink, "changed_retention_request"));
                }
                let Some(command) = previous.command.as_ref() else {
                    return Err(failure(sink, "publication_already_attempted"));
                };
                let receipt = self.receipt(&command.command_id)
                    .map_err(|_| failure(sink, "receipt_read_uncertain"))?
                    .ok_or_else(|| failure(sink, "canonical_commit_not_retained"))?;
                if receipt.request_hash != lab_core::request_hash(command)
                    .map_err(|_| failure(sink, "receipt_binding_refused"))? {
                    return Err(failure(sink, "receipt_binding_refused"));
                }
                drop(progress);
                sink.progress.borrow_mut().as_mut().expect("started").commit_verified = true;
                validate_current_sink_identity(self, sink)
                    .map_err(|_| failure(sink, "retention_identity_changed"))?;
                verify_retained(&self.private_archives, &retained)
                    .map_err(|_| failure(sink, "retained_originals_refused"))?;
                return Ok(StartupFailureRetained { receipt, manifest: retained.manifest,
                    parts: retained.document.parts });
            }
        }
        sink.current_before_publication(self)
            .map_err(|_| failure(sink, "preparation_changed_or_unavailable"))?;
        let mut publications: Vec<_> = retained.document.parts.iter().map(|p| PublicationMetadata {
            name: p.name.clone(), sha256: p.sha256.clone(), size_bytes: p.size_bytes,
            state: PublicationState::NotAttempted,
        }).collect();
        publications.push(PublicationMetadata { name: "custody-manifest".into(),
            sha256: retained.manifest.sha256.clone(), size_bytes: retained.manifest.size_bytes,
            state: PublicationState::NotAttempted });
        *sink.progress.borrow_mut() = Some(Progress { fingerprint, command: None,
            publications, commit_attempted: false, commit_verified: false });
        // Names are canonical-sorted, but caller bodies stay borrowed and are
        // never copied into a public artifact, event or diagnostic.
        for (index, reference) in retained.document.parts.iter().enumerate() {
            let body = parts.iter().find(|p| p.name == reference.name)
                .ok_or_else(|| failure(sink, "part_binding_refused"))?.bytes;
            publish_one(&self.private_archives, sink, index, body)?;
        }
        publish_one(&self.private_archives, sink, retained.document.parts.len(), &manifest_bytes)?;
        validate_current_sink_identity(self, sink)
            .map_err(|_| failure(sink, "retention_identity_changed"))?;
        verify_retained(&self.private_archives, &retained)
            .map_err(|_| failure(sink, "retained_originals_refused"))?;
        let info = canonical_tip(&self.connection)
            .map_err(|_| failure(sink, "canonical_tip_unavailable"))?;
        let reader = SqlReader(&self.connection);
        let preconditions = core::precondition_keys(&retained)
            .map_err(|_| failure(sink, "canonical_bindings_refused"))?.into_iter()
            .map(|key| reader.entity(&key).map(|e| (key, e.map_or(0, |e| e.version))))
            .collect::<Result<BTreeMap<_, _>, _>>()
            .map_err(|_| failure(sink, "canonical_bindings_refused"))?;
        let command = Envelope { schema_version: 2,
            command_id: format!("startup-failure-{}", retained.manifest.sha256),
            expected_head: Some(info.head), preconditions, command_type: core::COMMAND.into(),
            payload: json!({"manifest_sha256":retained.manifest.sha256}) };
        { let mut progress = sink.progress.borrow_mut(); let p = progress.as_mut().expect("started");
            p.command = Some(command.clone()); p.commit_attempted = true; }
        let evidence = core::Evidence { retained: retained.clone() };
        let (receipt, _) = self.commit_bound_all_with_startup(&command, None, None, None, None,
            None, None, None, None, None, None, None, None, None, None, None, Some(&evidence))
            .map_err(|_| failure(sink, "canonical_commit_uncertain"))?;
        sink.progress.borrow_mut().as_mut().expect("started").commit_verified = true;
        Ok(StartupFailureRetained { receipt, manifest: retained.manifest,
            parts: retained.document.parts })
    }
}

fn validate_current_sink_identity(store: &Store, sink: &StartupFailureRetention) -> Result<(), LabError> {
    let info = canonical_tip(&store.connection)?;
    let lock = store._writer_lock.metadata().map_err(|_| refused("startup custody writer unavailable"))?;
    let guard = store.private_archives.partitioned_publication_status()
        .map_err(|_| refused("startup custody guard unavailable"))?;
    if info.generation != sink.generation || info.sequence < sink.observed_sequence
        || store.private_archives.root() != sink.archive_root
        || lock.dev() != sink.writer_device || lock.ino() != sink.writer_inode
        || guard.stable_identity_sha256 != sink.archive_status.stable_identity_sha256
        || guard.plan != sink.archive_status.plan {
        return Err(refused("startup custody identity changed"));
    }
    Ok(())
}
fn build_retained(sink: &StartupFailureRetention, stage: &str, parts: &[StartupFailurePart<'_>])
    -> Result<core::RetainedData, LabError> {
    if !core::allowed_stage(stage) { return Err(refused("startup custody stage refused")); }
    // Admit the entire bounded set using lengths/names only before copying
    // names or hashing any payload. The private helper's result is a work-bound
    // witness only, never authenticity, publication or execution authority.
    let admitted = admit_parts(parts)?;
    let mut references = hashed_part_references(admitted);
    references.sort_by(|a, b| a.name.cmp(&b.name));
    let document = core::Manifest { schema_version: 1, profile: core::PROFILE.into(),
        generation: sink.generation.clone(), observed_head: sink.observed_head.clone(),
        observed_sequence: sink.observed_sequence,
        archive_guard_sha256: sink.archive_status.stable_identity_sha256.clone(),
        stage: stage.into(), parts: references };
    core::validate_manifest(&document)?;
    let bytes = record(&document)?;
    if bytes.len() as u64 > core::MAX_MANIFEST_BYTES { return Err(refused("startup custody manifest bound")); }
    Ok(core::RetainedData { manifest: core::ArchiveReference { sha256: sagrada_lab::sha256(&bytes),
        size_bytes: bytes.len() as u64 }, document })
}
struct AdmittedParts<'a, 'b> { parts: &'a [StartupFailurePart<'b>] }
fn admit_parts<'a, 'b>(parts: &'a [StartupFailurePart<'b>]) -> Result<AdmittedParts<'a, 'b>, LabError> {
    if parts.len() > core::MAX_PARTS { return Err(refused("startup custody part count refused")); }
    let mut names = std::collections::BTreeSet::new();
    let mut total = 0u64;
    for part in parts {
        if !core::allowed_name(part.name) || !names.insert(part.name)
            || part.bytes.is_empty() || part.bytes.len() as u64 > core::MAX_PART_BYTES {
            return Err(refused("startup custody part set refused"));
        }
        total = total.checked_add(part.bytes.len() as u64)
            .ok_or_else(|| refused("startup custody aggregate overflow"))?;
        if total > core::MAX_TOTAL_BYTES { return Err(refused("startup custody aggregate refused")); }
    }
    Ok(AdmittedParts { parts })
}
fn hashed_part_references(admitted: AdmittedParts<'_, '_>) -> Vec<core::PartReference> {
    admitted.parts.iter().map(|p| core::PartReference { name: p.name.into(),
        sha256: sagrada_lab::sha256(p.bytes), size_bytes: p.bytes.len() as u64 }).collect()
}
fn publish_one(archives: &ArchiveStore, sink: &StartupFailureRetention, index: usize, body: &[u8])
    -> Result<(), StartupFailureRetentionError> {
    // Mark before put: an error can leave precharged capacity, a temporary or
    // a published object with uncertain durability. No automatic retry occurs.
    { let mut progress = sink.progress.borrow_mut();
        progress.as_mut().expect("started").publications[index].state = PublicationState::PublicationUncertain; }
    let actual = archives.put(body).map_err(|_| failure(sink, "private_publication_uncertain"))?;
    {
        let mut progress = sink.progress.borrow_mut();
        let expected = &mut progress.as_mut().expect("started").publications[index];
        if actual.sha256 != expected.sha256 || actual.bytes != expected.size_bytes {
            expected.state = PublicationState::VerificationFailed;
            drop(progress);
            return Err(failure(sink, "private_publication_binding_refused"));
        }
        expected.state = PublicationState::Published;
    }
    if !archives.read(&actual.sha256).is_ok_and(|bytes| bytes == body) {
        sink.progress.borrow_mut().as_mut().expect("started").publications[index].state = PublicationState::VerificationFailed;
        return Err(failure(sink, "private_verification_failed"));
    }
    Ok(())
}
fn verify_retained(archives: &ArchiveStore, retained: &core::RetainedData) -> Result<(), LabError> {
    let bytes = archives.read(&retained.manifest.sha256)
        .map_err(|_| refused("startup custody manifest unavailable"))?;
    if bytes.len() as u64 != retained.manifest.size_bytes || bytes != record(&retained.document)? {
        return Err(refused("startup custody manifest differs"));
    }
    for (sha, size) in core::archive_references(retained)? {
        if archives.read(&sha).map_err(|_| refused("startup custody part unavailable"))?.len() as u64 != size {
            return Err(refused("startup custody part size differs"));
        }
    }
    Ok(())
}

pub(crate) fn replay(command: &Envelope, reader: &impl StateReader, archives: &ArchiveStore,
    connection: &Connection, generation: &str, before_sequence: u64) -> Result<Transition, LabError> {
    let sha = core::manifest_sha256(command)?;
    let bytes = archives.read(&sha).map_err(|_| refused("startup custody manifest unavailable"))?;
    if bytes.len() as u64 > core::MAX_MANIFEST_BYTES { return Err(refused("startup custody manifest bound")); }
    let document: core::Manifest = serde_json::from_value(lab_core::decode_record_json(&bytes)?)
        .map_err(|_| refused("startup custody manifest fields refused"))?;
    core::validate_manifest(&document)?;
    if record(&document)? != bytes || document.generation != generation
        || document.observed_sequence > before_sequence {
        return Err(refused("startup custody historical context differs"));
    }
    let original_head = if document.observed_sequence == 0 { crate::genesis(generation)? } else {
        connection.query_row("SELECT head FROM events WHERE sequence=?1", [crate::integer(document.observed_sequence)?],
            |row| row.get::<_, String>(0)).map_err(|_| refused("startup custody context missing"))?
    };
    if original_head != document.observed_head { return Err(refused("startup custody context head differs")); }
    let retained = core::RetainedData { manifest: core::ArchiveReference { sha256: sha,
        size_bytes: bytes.len() as u64 }, document };
    verify_retained(archives, &retained)?;
    core::decide(command, reader, &core::Evidence { retained })
}

#[cfg(test)]
#[path="startup_retention_tests.rs"]
mod tests;
