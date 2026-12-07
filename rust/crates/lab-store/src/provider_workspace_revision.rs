//! Pure, explicit forward preparation. No files, locks, initialization, slot
//! refund, custody observation or execution authority is produced here.
use super::{encoded, hash, need, Capacity, Header, MAX_HEADER, MAX_JOURNAL};
use crate::existing_host::physical_capacity::{Profile, KIMI_SESSION_WORKSPACE_PROFILE, PROVIDER_WORKSPACE_PROFILE};
use crate::provider_release::Release;
use lab_core::LabError;
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct HeaderReference {
    /// Exact encoded header INCLUDING its terminating newline.
    pub sha256: String,
    pub bytes: usize,
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RevisionReport {
    pub profile: String,
    pub old_sha256: String,
    pub new_sha256: String,
    pub old_geometry_sha256: String,
    pub new_geometry_sha256: String,
    pub old_header: HeaderReference,
    pub new_header: HeaderReference,
    pub retained_slots: u32,
    pub old_maximum_attempts: u32,
    pub new_maximum_attempts: u32,
    /// Any geometry change beyond interval and selected slot-file identity.
    /// A changed maximum ALWAYS sets this, including reductions.
    pub allocation_changed: bool,
    pub maximum_attempts_changed: bool,
    pub tail_sha256: String,
    pub tail_bytes: usize,
    pub execution_authority: bool,
    pub filesystem_mutated: bool,
    pub identities_observed: bool,
    pub physical_capacity_reserved: bool,
}
pub struct PreparedRevision {
    pub journal_bytes: Vec<u8>,
    pub report: RevisionReport,
}

/// Uses the EXISTING exact codecs. None selects legacy Header; Some selects
/// mapped-v2 and pins the SAME layout digest on both sides. There is no codec
/// migration or inferred layout. The caller must independently establish the
/// actual replacement identity/custody and any revised allocation authority.
fn header(profile: &Profile, layout_sha256: Option<&str>) -> Result<(Header, Vec<u8>), LabError> {
    let expected = Capacity::expected(profile)?;
    let mut raw = match layout_sha256 {
        None => {
            let raw = encoded(&expected)?;
            need(raw.len() < MAX_HEADER, "revision legacy header bound")?;
            raw
        }
        Some(layout) => {
            lab_core::validate_digest(layout)?;
            encoded(&serde_json::json!({"schema_version":2,
                "profile":"provider_workspace_mapped_header_v2",
                "host_geometry":expected,"layout_sha256":layout}))?
        }
    };
    raw.push(b'\n');
    if layout_sha256.is_some() {
        need(raw.len() < MAX_HEADER, "revision mapped header bound")?;
    }
    Ok((expected, raw))
}
fn allocation_projection(profile: &Profile) -> Result<serde_json::Value, LabError> {
    let mut value = serde_json::to_value(profile)
        .map_err(|_| super::invalid("revision profile encoding"))?;
    let object = value.as_object_mut().ok_or_else(|| super::invalid("revision profile object"))?;
    object.remove("valid_from_unix_seconds");
    object.remove("valid_until_unix_seconds");
    // File identity changes are explicit custody selections, not extra slots.
    object.get_mut("provider_workspaces").and_then(|v| v.as_object_mut())
        .ok_or_else(|| super::invalid("revision workspace object"))?.remove("slot_journal");
    Ok(value)
}

/// Prepare a complete candidate replacement from a complete bounded old journal.
/// Both profiles are explicit typed inputs; raw old bytes must start with the
/// exact old profile/codec header. Only the header is replaced. Every retained
/// digest/newline tail byte survives in the same order, including slots without
/// a corresponding directory. This function cannot attest those directories.
pub fn prepare(old_raw: &[u8], old_profile: &Profile, new_profile: &Profile,
               layout_sha256: Option<&str>) -> Result<PreparedRevision, LabError> {
    compile_revision(old_raw, old_profile, new_profile, layout_sha256, None, None)
}

/// Compile a replacement for an explicitly selected daemon release. The caller
/// still has to authenticate the release and fence both writers before exchange.
pub fn prepare_release_successor(
    old_raw: &[u8],
    old_profile: &Profile,
    new_profile: &Profile,
    layout_sha256: &str,
    successor_sha256: &str,
) -> Result<PreparedRevision, LabError> {
    lab_core::validate_digest(successor_sha256)?;
    need(
        new_profile.installed_daemon_sha256 == successor_sha256
            && old_profile.installed_daemon_sha256 != successor_sha256,
        "revision successor release differs",
    )?;
    let mut normalized = new_profile.clone();
    normalized.installed_daemon_sha256.clone_from(&old_profile.installed_daemon_sha256);
    need(
        allocation_projection(old_profile)? == allocation_projection(&normalized)?,
        "release successor cannot change workspace allocation",
    )?;
    compile_revision(old_raw, old_profile, new_profile, Some(layout_sha256), Some(successor_sha256), None)
}

/// Prepare the first mapped release that accounts for a retired archive. The
/// physical verifier and write fence are separate activation inputs.
pub fn prepare_archived_release_successor(
    old_raw: &[u8],
    old_profile: &Profile,
    new_profile: &Profile,
    layout_sha256: &str,
    successor_sha256: &str,
) -> Result<PreparedRevision, LabError> {
    lab_core::validate_digest(successor_sha256)?;
    need(old_profile.provider_workspaces.retired_archive.is_none()
        && new_profile.provider_workspaces.retired_archive.is_some()
        && new_profile.installed_daemon_sha256 == successor_sha256
        && old_profile.installed_daemon_sha256 != successor_sha256
        && new_profile.provider_workspaces.maximum_attempts >= old_profile.provider_workspaces.maximum_attempts,
        "archive successor requires a new release and first archive selection")?;
    let mut normalized = new_profile.clone();
    normalized.installed_daemon_sha256.clone_from(&old_profile.installed_daemon_sha256);
    normalized.provider_workspaces.retired_archive = None;
    normalized.provider_workspaces.maximum_attempts = old_profile.provider_workspaces.maximum_attempts;
    let prior_files = old_profile.provider_private.allocation.new_lifecycle_growth.maximum_files;
    let successor_files = &mut normalized.provider_private.allocation.new_lifecycle_growth.maximum_files;
    need(*successor_files >= prior_files,
        "archive successor cannot reduce provider result capacity")?;
    *successor_files = prior_files;
    need(allocation_projection(old_profile)? == allocation_projection(&normalized)?,
        "archive successor cannot change unrelated allocation")?;
    compile_revision(old_raw, old_profile, new_profile, Some(layout_sha256), Some(successor_sha256), None)
}

/// Prepare a mapped journal for a separately qualified sender release.
/// Existing slot IDs still consume capacity. Their workspaces and original
/// sender must remain available for recovery under their original attribution.
pub fn prepare_sender_successor(
    old_raw: &[u8],
    old_profile: &Profile,
    new_profile: &Profile,
    layout_sha256: &str,
    predecessor_sender: &str,
    successor_sender: &str,
) -> Result<PreparedRevision, LabError> {
    sender_successor(old_raw, old_profile, new_profile, layout_sha256, predecessor_sender, successor_sender, None)
}

/// Advance the source envelope only for a checked six-file Kimi release. Existing
/// archived measurements and consumed slot bytes remain bound to their originals.
pub fn prepare_kimi_sender_successor(old_raw: &[u8], old_profile: &Profile, new_profile: &Profile,
    layout_sha256: &str, predecessor_sender: &str, successor_sender: &str, release: &Release,
) -> Result<PreparedRevision, LabError> {
    crate::provider_release::validate_release(release)?;
    need(release.is_kimi_session() && release.release_sha256 == successor_sender
        && old_profile.provider_workspaces.source_bound_profile == PROVIDER_WORKSPACE_PROFILE
        && new_profile.provider_workspaces.source_bound_profile == release.workspace_profile(),
        "six-file Kimi workspace successor differs")?;
    sender_successor(old_raw, old_profile, new_profile, layout_sha256, predecessor_sender, successor_sender, Some(release))
}

fn sender_successor(old_raw: &[u8], old_profile: &Profile, new_profile: &Profile,
    layout_sha256: &str, predecessor_sender: &str, successor_sender: &str, kimi: Option<&Release>,
) -> Result<PreparedRevision, LabError> {
    lab_core::validate_digest(predecessor_sender)?;
    lab_core::validate_digest(successor_sender)?;
    need(
        predecessor_sender != successor_sender
            && old_profile.provider_workspaces.adapter_release_sha256 == predecessor_sender
            && new_profile.provider_workspaces.adapter_release_sha256 == successor_sender,
        "revision sender release pins differ",
    )?;
    let mut normalized = new_profile.clone();
    normalized.provider_workspaces.adapter_release_sha256 = predecessor_sender.into();
    if kimi.is_some() {
        normalized.provider_workspaces.source_bound_profile = PROVIDER_WORKSPACE_PROFILE.into();
    }
    need(
        allocation_projection(old_profile)? == allocation_projection(&normalized)?,
        "sender successor cannot change workspace allocation",
    )?;
    compile_revision(
        old_raw, old_profile, new_profile, Some(layout_sha256), None, Some(successor_sender),
    )
}

fn compile_revision(
    old_raw: &[u8],
    old_profile: &Profile,
    new_profile: &Profile,
    layout_sha256: Option<&str>,
    successor_sha256: Option<&str>,
    successor_sender: Option<&str>,
) -> Result<PreparedRevision, LabError> {
    compile_validated_revision(old_raw, old_profile, new_profile, layout_sha256,
        successor_sha256, successor_sender, false)
}

#[path="workspace_archive_extension.rs"]
pub mod archive_extension;

fn compile_validated_revision(old_raw: &[u8], old_profile: &Profile, new_profile: &Profile,
    layout_sha256: Option<&str>, successor_sha256: Option<&str>, successor_sender: Option<&str>,
    archive_extension: bool,
) -> Result<PreparedRevision, LabError> {
    need(old_raw.len() <= MAX_JOURNAL, "revision journal bound")?;
    old_profile.bounds()?;
    new_profile.bounds()?;
    need(old_profile.schema_version == new_profile.schema_version
        && old_profile.profile == new_profile.profile
        && old_profile.generation == new_profile.generation
        && old_profile.boot_id == new_profile.boot_id
        && successor_sha256.unwrap_or(&old_profile.installed_daemon_sha256) == new_profile.installed_daemon_sha256
        && successor_sender.unwrap_or(&old_profile.provider_workspaces.adapter_release_sha256)
            == new_profile.provider_workspaces.adapter_release_sha256
        && (old_profile.provider_workspaces.source_bound_profile == new_profile.provider_workspaces.source_bound_profile
            || successor_sender.is_some() && old_profile.provider_workspaces.source_bound_profile == PROVIDER_WORKSPACE_PROFILE
                && new_profile.provider_workspaces.source_bound_profile == KIMI_SESSION_WORKSPACE_PROFILE)
        && old_profile.provider_workspaces.root == new_profile.provider_workspaces.root
        && old_profile.primary.root == new_profile.primary.root,
        "revision fixed host or provider binding differs")?;
    let old_place = old_profile.provider_workspaces.slot_journal;
    let new_place = new_profile.provider_workspaces.slot_journal;
    need(new_place.device == old_place.device && new_place.mount_id == old_place.mount_id
        && new_place.device > 0 && new_place.mount_id > 0 && new_place.inode > 0,
        "revision slot journal device or mount differs")?;
    let (old_header, old_bytes) = header(old_profile, layout_sha256)?;
    let (new_header, new_bytes) = header(new_profile, layout_sha256)?;
    need(old_raw.starts_with(&old_bytes), "revision old header differs")?;
    let tail = &old_raw[old_bytes.len()..];
    need(tail.len() % 65 == 0, "revision partial slot tail")?;
    let mut seen = BTreeSet::new();
    for row in tail.chunks_exact(65) {
        need(row[64] == b'\n', "revision slot framing differs")?;
        let digest = std::str::from_utf8(&row[..64])
            .map_err(|_| super::invalid("revision slot encoding"))?;
        lab_core::validate_digest(digest)?;
        need(seen.insert(digest), "revision duplicate slot")?;
    }
    let count = seen.len();
    need(count <= old_header.maximum_attempts as usize, "revision old capacity exceeded")?;
    need(count <= new_header.maximum_attempts as usize, "revision new capacity below retained count")?;
    let before_archive = old_profile.provider_workspaces.retired_archive.as_ref();
    let after_archive = new_profile.provider_workspaces.retired_archive.as_ref();
    if let Some(archive) = after_archive {
        need(layout_sha256.is_some() && archive.slots.iter().all(|slot| seen.contains(slot.as_str())),
            "revision archive requires a mapped journal and exact retained slots")?;
    }
    if let Some(before) = before_archive {
        need(archive_extension || after_archive.is_some_and(|after| after.slots == before.slots
            && after.manifest_sha256 == before.manifest_sha256 && after.allocated == before.allocated),
            "revision cannot silently change an existing archive selection")?;
    }
    let length = new_bytes.len().checked_add(tail.len())
        .ok_or_else(|| super::invalid("revision size overflow"))?;
    need(length <= MAX_JOURNAL, "revision prepared journal bound")?;
    let mut prepared = Vec::with_capacity(length);
    prepared.extend_from_slice(&new_bytes);
    prepared.extend_from_slice(tail);
    let changed_max = old_header.maximum_attempts != new_header.maximum_attempts;
    let report = RevisionReport {
        profile: "provider_workspace_revision_prepared_v1".into(),
        old_sha256: hash(old_raw), new_sha256: hash(&prepared),
        old_geometry_sha256: old_header.geometry_sha256,
        new_geometry_sha256: new_header.geometry_sha256,
        old_header: HeaderReference {sha256:hash(&old_bytes), bytes:old_bytes.len()},
        new_header: HeaderReference {sha256:hash(&new_bytes), bytes:new_bytes.len()},
        retained_slots: count as u32,
        old_maximum_attempts:old_header.maximum_attempts,
        new_maximum_attempts:new_header.maximum_attempts,
        allocation_changed: changed_max || allocation_projection(old_profile)? != allocation_projection(new_profile)?,
        maximum_attempts_changed:changed_max, tail_sha256:hash(tail), tail_bytes:tail.len(),
        execution_authority:false, filesystem_mutated:false, identities_observed:false,
        physical_capacity_reserved:false,
    };
    Ok(PreparedRevision { journal_bytes:prepared, report })
}

#[cfg(test)]
mod tests {
    use super::*;
    const LAYOUT: &str = "9a7dd72e2567900b5a7f330918139cb4878dfcabec91289f2dcdc33f7ab546a6";
    // Derived metadata fixture, NOT collected journal bytes or live custody.
    fn profile() -> Profile {
        serde_json::from_str(include_str!("provider_workspace_revision_fixtures/old_profile.json")).unwrap()
    }
    fn revised(old: &Profile) -> Profile {
        let mut p = old.clone();
        p.valid_from_unix_seconds += 100;
        p.valid_until_unix_seconds += 100;
        p.provider_workspaces.slot_journal.inode += 1_000_000;
        p
    }
    fn journal(p: &Profile, layout: Option<&str>, count: usize) -> Vec<u8> {
        let mut out = header(p, layout).unwrap().1;
        for n in 0..count {out.extend_from_slice(format!("{n:064x}\n").as_bytes());}
        out
    }
    #[test]
    fn derived_mapped_header_matches_retained_host_receipt_digest() {
        let p = profile();
        let bytes = journal(&p, Some(LAYOUT), 0);
        assert_eq!(bytes.len(),636);
        assert_eq!(hash(&bytes),"3554a453dab4920a7ffb8b26625ef7779153f5fb38a4318414ebf50ceb698af7");
        assert_eq!(hash(&encoded(&p).unwrap()),"99fc2ed29a306c78c44cdc6303d70da427a5494aeaaba7651e25756bbde0edba");
    }
    #[test]
    fn interval_and_supplied_inode_revision_preserves_zero_or_several_slots() {
        let old = profile(); let new = revised(&old);
        for count in [0,3] {
            let raw = journal(&old,Some(LAYOUT),count);
            let result = prepare(&raw,&old,&new,Some(LAYOUT)).unwrap();
            let old_header_length = result.report.old_header.bytes;
            assert_eq!(&raw[old_header_length..],&result.journal_bytes[result.report.new_header.bytes..]);
            assert_eq!(result.report.retained_slots,count as u32);
            assert_eq!(result.report.old_sha256,hash(&raw));
            assert_eq!(result.report.new_sha256,hash(&result.journal_bytes));
            assert!(!result.report.allocation_changed);
            assert!(!result.report.execution_authority && !result.report.filesystem_mutated
                && !result.report.identities_observed && !result.report.physical_capacity_reserved);
        }
    }
    #[test]
    fn archive_selection_charges_measured_space_and_keeps_consumed_slots() {
        use crate::existing_host::physical_capacity::{RetiredWorkspaceArchive, Space};
        let old = profile();
        let mut new = revised(&old);
        let archived = Space { bytes: 8192, inodes: 4 };
        let slot = format!("{:064x}", 0);
        new.provider_workspaces.retired_archive = Some(RetiredWorkspaceArchive {
            manifest_sha256: "f".repeat(64),
            slots: vec![slot],
            allocated: archived,
        });
        let raw = journal(&old, Some(LAYOUT), 2);
        let result = prepare(&raw, &old, &new, Some(LAYOUT)).unwrap();
        assert!(result.report.allocation_changed);
        assert_eq!(result.report.retained_slots, 2);
        assert_eq!(&raw[result.report.old_header.bytes..], &result.journal_bytes[result.report.new_header.bytes..]);
        let mut control = revised(&old);
        control.provider_workspaces.maximum_attempts -= 1;
        let normal = control.bounds().unwrap().provider_workspaces;
        let with_archive = new.bounds().unwrap().provider_workspaces;
        assert_eq!(with_archive.bytes, normal.bytes + archived.bytes);
        assert_eq!(with_archive.inodes, normal.inodes + archived.inodes);
        assert!(prepare(&journal(&old, Some(LAYOUT), 0), &old, &new, Some(LAYOUT)).is_err());
        assert!(prepare(&journal(&old, None, 2), &old, &new, None).is_err());
        assert!(prepare(&result.journal_bytes, &new, &revised(&old), Some(LAYOUT)).is_err());
        let release = "e".repeat(64);
        new.installed_daemon_sha256 = release.clone();
        assert!(prepare_release_successor(&raw, &old, &new, LAYOUT, &release).is_err());
        assert!(prepare_archived_release_successor(&raw, &old, &new, LAYOUT, &release).is_ok());
        new.provider_private.allocation.new_lifecycle_growth.maximum_files += 12;
        assert!(prepare_archived_release_successor(&raw, &old, &new, LAYOUT, &release).is_ok());
        new.provider_private.allocation.new_lifecycle_growth.maximum_files -= 13;
        assert!(prepare_archived_release_successor(&raw, &old, &new, LAYOUT, &release).is_err());
        new.provider_private.allocation.new_lifecycle_growth.maximum_files += 13;
        new.primary_safety_slack.bytes += 4096;
        assert!(prepare_archived_release_successor(&raw, &old, &new, LAYOUT, &release).is_err());
    }
    #[test]
    fn old_profile_layout_codec_and_header_must_match_exactly() {
        let old = profile();let new = revised(&old);let raw = journal(&old,Some(LAYOUT),0);
        let mut different = old.clone();different.valid_until_unix_seconds+=1;
        assert!(prepare(&raw,&different,&new,Some(LAYOUT)).is_err());
        assert!(prepare(&raw,&old,&new,Some(&"e".repeat(64))).is_err());
        assert!(prepare(&raw,&old,&new,None).is_err());
        let mut bad = raw.clone();bad[0]=b' ';
        assert!(prepare(&bad,&old,&new,Some(LAYOUT)).is_err());
    }
    #[test]
    fn fixed_host_and_provider_bindings_refuse_changes() {
        let old = profile();let raw = journal(&old,Some(LAYOUT),0);
        let mut cases = Vec::new();
        let mut p=revised(&old);p.provider_workspaces.root.inode+=2_000_000;cases.push(p);
        let mut p=revised(&old);p.generation="different_generation".into();p.database.profile.authority_generation=p.generation.clone();cases.push(p);
        let mut p=revised(&old);p.boot_id="11111111-1111-1111-1111-111111111111".into();cases.push(p);
        let mut p=revised(&old);p.provider_workspaces.adapter_release_sha256="c".repeat(64);cases.push(p);
        let mut p=revised(&old);p.installed_daemon_sha256="d".repeat(64);cases.push(p);
        let mut p=revised(&old);p.schema_version=2;cases.push(p);
        let mut p=revised(&old);p.provider_workspaces.slot_journal.device+=1;cases.push(p);
        let mut p=revised(&old);p.provider_workspaces.slot_journal.mount_id+=1;cases.push(p);
        let mut p=revised(&old);p.provider_workspaces.slot_journal.inode=0;cases.push(p);
        for p in cases {assert!(prepare(&raw,&old,&p,Some(LAYOUT)).is_err());}
    }
    #[test]
    fn sender_successor_binds_both_releases_and_preserves_old_slot_bytes() {
        let old = profile();
        let raw = journal(&old, Some(LAYOUT), 3);
        let before = &old.provider_workspaces.adapter_release_sha256;
        let after = "c".repeat(64);
        let mut new = revised(&old);
        new.provider_workspaces.adapter_release_sha256 = after.clone();
        let result = prepare_sender_successor(&raw, &old, &new, LAYOUT, before, &after).unwrap();
        assert_eq!(result.report.retained_slots, 3);
        assert_eq!(&raw[result.report.old_header.bytes..],
                   &result.journal_bytes[result.report.new_header.bytes..]);
        assert!(!result.report.execution_authority && !result.report.filesystem_mutated);
        assert!(prepare_sender_successor(&raw, &old, &new, LAYOUT, &after, before).is_err());
        assert!(prepare(&raw, &old, &new, Some(LAYOUT)).is_err());
        new.provider_workspaces.maximum_attempts += 1;
        assert!(prepare_sender_successor(&raw, &old, &new, LAYOUT, before, &after).is_err());
    }

    #[test]
    fn six_source_sender_changes_only_its_envelope_and_preserves_the_old_journal_tail() {
        let (_temp, path) = crate::provider_release::tests::fixture();
        let prior = crate::provider_release::LoadedRelease::load(&path).unwrap().config().release.clone();
        let mut release = prior.clone();
        release.schema_version = 3;
        release.adapter = "rust_kimi_session_bridge_v1".into();
        release.account_references = [("openrouter_inferencenet".into(), "generated-account".into())].into();
        for name in ["kimi_capped_request_v1.py", "rust_kimi_session_bridge_v1.py"] {
            release.source_sha256.insert(name.into(),hash(name.as_bytes()));
        }
        let mut record = serde_json::to_value(&release).unwrap();
        record.as_object_mut().unwrap().remove("release_sha256");
        release.release_sha256 = hash(&encoded(&record).unwrap());
        let old = profile();
        let before = &old.provider_workspaces.adapter_release_sha256;
        let after = &release.release_sha256;
        let mut new = revised(&old);
        new.provider_workspaces.source_bound_profile = release.workspace_profile().into();
        new.provider_workspaces.adapter_release_sha256.clone_from(after);
        let raw = journal(&old, Some(LAYOUT), 3);
        let compile = |p: &Profile, r: &Release| prepare_kimi_sender_successor(&raw, &old, p, LAYOUT, before, after, r);
        let result = compile(&new, &release).unwrap();
        assert_eq!(result.report.retained_slots, 3);
        assert_eq!(&result.journal_bytes[result.report.new_header.bytes..], &raw[result.report.old_header.bytes..]);
        assert!(result.report.allocation_changed && !result.report.execution_authority);
        assert!(prepare_sender_successor(&raw, &old, &new, LAYOUT, before, after).is_err());
        assert!(compile(&new, &prior).is_err());
        new.provider_workspaces.maximum_attempts += 1;
        assert!(compile(&new, &release).is_err());
    }
    #[test]
    fn explicit_release_successor_keeps_slot_bytes_and_rejects_capacity_changes() {
        let old = profile();
        let raw = journal(&old, Some(LAYOUT), 3);
        let mut new = revised(&old);
        let successor = "d".repeat(64);
        new.installed_daemon_sha256.clone_from(&successor);
        let result = prepare_release_successor(&raw, &old, &new, LAYOUT, &successor).unwrap();
        assert_eq!(result.report.retained_slots, 3);
        assert_eq!(
            &raw[result.report.old_header.bytes..],
            &result.journal_bytes[result.report.new_header.bytes..],
        );
        assert!(prepare_release_successor(&raw, &old, &new, LAYOUT, &"e".repeat(64)).is_err());
        new.provider_workspaces.maximum_attempts += 1;
        assert!(prepare_release_successor(&raw, &old, &new, LAYOUT, &successor).is_err());
    }
    #[test]
    fn corrupt_duplicate_partial_and_overcapacity_tail_refuse() {
        let old=profile();let new=revised(&old);let raw=journal(&old,Some(LAYOUT),2);
        let base=header(&old,Some(LAYOUT)).unwrap().1.len();
        let mut bad=raw.clone();bad.pop();assert!(prepare(&bad,&old,&new,Some(LAYOUT)).is_err());
        let mut bad=raw.clone();bad[base]=b'G';assert!(prepare(&bad,&old,&new,Some(LAYOUT)).is_err());
        let mut bad=raw.clone();bad[base+64]=b' ';assert!(prepare(&bad,&old,&new,Some(LAYOUT)).is_err());
        let mut bad=raw.clone();bad[base+65..base+130].copy_from_slice(&raw[base..base+65]);assert!(prepare(&bad,&old,&new,Some(LAYOUT)).is_err());
        let over=journal(&old,Some(LAYOUT),old.provider_workspaces.maximum_attempts as usize+1);
        assert!(prepare(&over,&old,&new,Some(LAYOUT)).is_err());
        assert!(prepare(&vec![0;MAX_JOURNAL+1],&old,&new,Some(LAYOUT)).is_err());
    }
    #[test]
    fn no_refund_capacity_below_retained_count_and_allocation_change_reported() {
        let old=profile();let mut new=revised(&old);let raw=journal(&old,Some(LAYOUT),3);
        new.provider_workspaces.maximum_attempts=2;
        assert!(prepare(&raw,&old,&new,Some(LAYOUT)).is_err());
        new.provider_workspaces.maximum_attempts=3;
        let reduced=prepare(&raw,&old,&new,Some(LAYOUT)).unwrap();
        assert!(reduced.report.maximum_attempts_changed && reduced.report.allocation_changed);
        assert_eq!(reduced.report.retained_slots,3);
        new.provider_workspaces.maximum_attempts=old.provider_workspaces.maximum_attempts+1;
        let raised=prepare(&raw,&old,&new,Some(LAYOUT)).unwrap();
        assert!(raised.report.maximum_attempts_changed && raised.report.allocation_changed);
        new=revised(&old);new.primary_metadata.bytes+=4096;
        assert!(prepare(&raw,&old,&new,Some(LAYOUT)).unwrap().report.allocation_changed);
    }
    #[test]
    fn legacy_codec_remains_exact_and_does_not_accept_mapped_bytes() {
        let old=profile();let new=revised(&old);let raw=journal(&old,None,2);
        let mut expected=encoded(&Capacity::expected(&old).unwrap()).unwrap();expected.push(b'\n');
        assert!(raw.starts_with(&expected));
        let result=prepare(&raw,&old,&new,None).unwrap();
        assert_eq!(&result.journal_bytes[result.report.new_header.bytes..],&raw[expected.len()..]);
        assert!(prepare(&raw,&old,&new,Some(LAYOUT)).is_err());
    }
    #[test]
    fn existing_legacy_slot_reader_still_rejects_changed_header_or_partial_tail() {
        use std::{fs::{File,OpenOptions},io::Write,sync::Arc};
        let old=profile();let root=tempfile::tempdir().unwrap();let path=root.path().join(super::super::JOURNAL);
        let mut raw=journal(&old,None,2);
        let write=|raw:&[u8]| {let mut f=File::create(&path).unwrap();f.write_all(raw).unwrap();};
        write(&raw);
        let bytes=header(&old,None).unwrap().1;
        let capacity=Capacity(Arc::new(super::super::Inner {
            root:root.path().into(),held:File::open(root.path()).unwrap(),
            journal:OpenOptions::new().read(true).write(true).open(&path).unwrap(),
            header:Capacity::expected(&old).unwrap(),header_bytes:bytes,
            source_bound_profile:old.provider_workspaces.source_bound_profile.clone(),
            valid_from:old.valid_from_unix_seconds,valid_until:old.valid_until_unix_seconds,
            boot_id:old.boot_id.clone(),mapping:None,mapped_profile:None,
        }));
        let f=File::open(&path).unwrap();assert_eq!(capacity.slots(&f).unwrap().len(),2);
        raw.pop();write(&raw);assert!(capacity.slots(&File::open(&path).unwrap()).is_err());
        let mut raw=journal(&old,None,0);raw[0]=b' ';write(&raw);
        assert!(capacity.slots(&File::open(&path).unwrap()).is_err());
    }
}
