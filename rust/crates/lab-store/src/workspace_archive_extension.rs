//! Pure compilation from two pinned archive manifests and a stopped ledger observation.
//! Physical archive verification and the writer fence belong to selection.
use super::{allocation_projection, compile_validated_revision, encoded, hash, need, PreparedRevision, Profile};
use crate::existing_host::physical_capacity::RetiredWorkspaceArchive;
use lab_core::{provider_storage::{Limits, PER_EXECUTION}, LabError};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
struct Copy {
    slot: String,
    attempt: String,
    tree_sha256: String,
    entries: u64,
    allocated_bytes: u64,
    archive_inode: u64,
}

#[derive(Deserialize)]
struct Manifest {
    schema_version: u64,
    generation: String,
    sequence: u64,
    head: String,
    journal_sha256: String,
    archive_inode: u64,
    filesystem_device: u64,
    copies: Vec<Copy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Closed {
    attempt_id: String,
    execution_id: String,
    collection_id: String,
    request_sha256: String,
    close_command_id: String,
    close_sequence: u64,
    close_event_sha256: String,
    close_request_sha256: String,
    charged: Limits,
    released: Limits,
    tree_sha256: String,
    entries: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    profile: String,
    generation: String,
    sequence: u64,
    head: String,
    old_journal_sha256: String,
    old_geometry_sha256: String,
    pool: Limits,
    baseline_charged: Limits,
    tiny_reserved: Limits,
    reserved: Limits,
    closed: Vec<Closed>,
}

fn fail(s: &str) -> LabError { LabError::Invalid(s.into()) }

fn decode<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T, LabError> {
    need(!raw.is_empty() && raw.len() <= 65536, "archive evidence length differs")?;
    let v = lab_core::decode_record_json(raw)?;
    serde_json::from_value(v).map_err(|_|fail("archive evidence fields differ"))
}

fn manifest(raw: &[u8], p: &Profile, selection: &RetiredWorkspaceArchive)
    -> Result<(Manifest, BTreeMap<String, (String, String, u64)>), LabError>
{
    need(hash(raw) == selection.manifest_sha256, "archive evidence digest differs")?;
    let m: Manifest = decode(raw)?;
    // The original V1 sealed manifest defines this exact source envelope.
    need(m.schema_version == 1 && p.provider_workspaces.source_bound_profile ==
        "fixed_provider_33_children_32mib_files_v1" && m.generation == p.generation &&
        m.filesystem_device == p.primary.root.device && m.archive_inode > 0 && m.sequence > 0 &&
        !m.copies.is_empty() && m.copies.len() <= 64, "archive geometry and generation differ")?;
    for digest in [&m.head, &m.journal_sha256] { lab_core::validate_digest(digest)?; }
    let mut copies = BTreeMap::new();
    let mut inodes = BTreeSet::from([m.archive_inode]);
    let mut allocated = 0u64;
    let mut entries = 2u64; // sealed root and its manifest
    for c in &m.copies {
        lab_core::validate_id(&c.attempt)?;
        lab_core::validate_digest(&c.tree_sha256)?;
        let slot = hash(format!("{}\0{}", m.generation, c.attempt).as_bytes());
        need(c.slot == slot && c.entries > 0 && c.archive_inode > 0 && inodes.insert(c.archive_inode) &&
            copies.insert(slot, (c.attempt.clone(), c.tree_sha256.clone(), c.entries)).is_none(),
            "duplicate or mismatched archive attempt")?;
        allocated = allocated.checked_add(c.allocated_bytes).ok_or_else(||fail("archive space overflow"))?;
        entries = entries.checked_add(c.entries).ok_or_else(||fail("archive entry overflow"))?;
    }
    need(copies.keys().eq(selection.slots.iter()) && entries == selection.allocated.inodes &&
        allocated <= selection.allocated.bytes, "manifest and measured selection differ")?;
    Ok((m, copies))
}

/// The candidate covers only workspace slots, their sealed archive and the
/// matching full provider result-name allowance. Financial and execution
/// rights remain entirely outside this compiler.
pub fn prepare(old_raw: &[u8], old: &Profile, new: &Profile, layout: &str,
    old_manifest: &[u8], new_manifest: &[u8], observation: &[u8],
) -> Result<PreparedRevision, LabError> {
    lab_core::validate_digest(layout)?;
    let old_archive = old.provider_workspaces.retired_archive.as_ref().ok_or_else(||fail("predecessor archive absent"))?;
    let new_archive = new.provider_workspaces.retired_archive.as_ref().ok_or_else(||fail("successor archive absent"))?;
    let (prior, inherited) = manifest(old_manifest, old, old_archive)?;
    let (successor, all) = manifest(new_manifest, new, new_archive)?;
    let snap: Observation = decode(observation)?;
    need(snap.profile == "terminal_workspace_extension_observation_v1" && snap.generation == old.generation &&
        snap.sequence == successor.sequence && snap.head == successor.head && prior.sequence < snap.sequence &&
        successor.journal_sha256 == snap.old_journal_sha256 && snap.old_journal_sha256 == hash(old_raw) &&
        snap.old_geometry_sha256 == hash(&encoded(old)?) && prior.archive_inode != successor.archive_inode &&
        old_archive.manifest_sha256 != new_archive.manifest_sha256 && old_archive.allocated.bytes <= new_archive.allocated.bytes &&
        old_archive.allocated.inodes < new_archive.allocated.inodes,
        "archive transition ancestry or measurement differs")?;
    let original = &old.provider_workspaces;
    let changed = &new.provider_workspaces;
    let growth = changed.maximum_attempts.checked_sub(original.maximum_attempts)
        .ok_or_else(||fail("lifetime capacity reduced"))?;
    need(growth > 0 && !snap.closed.is_empty() && growth as usize <= snap.closed.len() &&
        original.slot_journal.inode != changed.slot_journal.inode &&
        new.valid_from_unix_seconds == old.valid_from_unix_seconds &&
        new.valid_until_unix_seconds == old.valid_until_unix_seconds,
        "archive extension needs new slots within physical retirement and the same service term")?;
    let old_pool = old.provider_private.allocation.new_lifecycle_growth;
    let new_pool = new.provider_private.allocation.new_lifecycle_growth;
    let copies = u64::from(growth);
    let extra = Limits { maximum_files: PER_EXECUTION.maximum_files * copies,
        maximum_payload_bytes: PER_EXECUTION.maximum_payload_bytes * copies };
    let consumed = snap.baseline_charged.checked_add(snap.tiny_reserved)?.checked_add(snap.reserved)?;
    need(snap.pool.maximum_files == old_pool.maximum_files &&
        snap.pool.maximum_payload_bytes == old_pool.maximum_payload_bytes && snap.pool.contains(consumed) &&
        old_pool.maximum_files.checked_add(extra.maximum_files) == Some(new_pool.maximum_files) &&
        new_pool.maximum_payload_bytes == old_pool.maximum_payload_bytes &&
        new_pool.maximum_payload_bytes >= consumed.checked_add(extra)?.maximum_payload_bytes,
        "full result reservations or retained allocations do not fit")?;
    let mut control = new.clone();
    control.provider_workspaces.retired_archive.clone_from(&old.provider_workspaces.retired_archive);
    control.provider_workspaces.maximum_attempts = original.maximum_attempts;
    control.provider_private.allocation.new_lifecycle_growth.maximum_files = old_pool.maximum_files;
    need(allocation_projection(&control)? == allocation_projection(old)?,
        "unrelated physical allocation, sender or release changed")?;
    let mut expected = inherited;
    let mut executions = BTreeSet::new();
    let mut closures = BTreeSet::new();
    let mut collections = BTreeSet::new();
    for row in snap.closed {
        lab_core::validate_id(&row.execution_id)?;
        lab_core::validate_id(&row.attempt_id)?;
        lab_core::validate_id(&row.collection_id)?;
        lab_core::validate_id(&row.close_command_id)?;
        for d in [&row.close_request_sha256, &row.close_event_sha256, &row.request_sha256, &row.tree_sha256] {
            lab_core::validate_digest(d)?;
        }
        need(row.close_sequence > 0 && row.close_sequence <= snap.sequence && row.entries > 0 &&
            row.charged.checked_add(row.released)? == PER_EXECUTION && executions.insert(row.execution_id) &&
            closures.insert(row.close_sequence) && collections.insert(row.collection_id),
            "terminal closure identity or complete storage charge differs")?;
        let slot = hash(format!("{}\0{}", snap.generation, row.attempt_id).as_bytes());
        need(expected.insert(slot, (row.attempt_id, row.tree_sha256, row.entries)).is_none(),
            "attempt already archived or listed twice")?;
    }
    need(expected == all, "successor does not preserve all prior contents and exactly the measured closed additions")?;
    compile_validated_revision(old_raw, old, new, Some(layout), None, None, true)
}
