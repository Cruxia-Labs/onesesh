//! Retained private exposure provenance. Production derives Unknown only; no
//! administrator JSON is promoted to a provider bill or financial upper bound.
use crate::{request_hash, storage, SqlReader, Store};
use lab_accounting::{legacy_exposure as calc, Total};
use lab_artifacts::ArchiveStore;
use lab_core::{exposure as core, Envelope, LabError, StateReader};
use serde::{Deserialize, Serialize};
use serde_json::{json, value::RawValue};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const MAX_CONTROL: usize = 1024 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilePin {
    pub path: PathBuf,
    pub sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    pub profile: String,
    pub document: FilePin,
    pub facts: Vec<FilePin>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactDocument {
    pub schema_version: u32,
    pub profile: String,
    pub handoff_id: String,
    pub source_inventory_sha256: String,
    pub group_id: String,
    pub execution_ids: Vec<String>,
    pub members: Vec<calc::AttemptRef>,
    pub disposition: FixtureDisposition,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureDisposition {
    Bound {
        basis: calc::BoundBasis,
        upper_nano_usd: Total,
        valid_from_unix_seconds: u64,
        valid_until_unix_seconds: u64,
    },
    Unsupported {
        reason: calc::UnsupportedReason,
    },
}
#[derive(Clone)]
pub struct FixedExposureVerifier {
    config_pin: FilePin,
}
pub enum ExposureAdmission {
    Retained(crate::Receipt),
    Pending(ExposureSnapshot),
}
pub struct ExposureSnapshot {
    command: Envelope,
    generation: String,
    bindings: core::Bindings,
    archives: ArchiveStore,
}
pub struct VerifiedExposureCommand {
    command: Envelope,
    generation: String,
    archive_root: PathBuf,
    committed: CommitEvidence,
}
pub(crate) struct CommitEvidence {
    pub(crate) evidence: core::Evidence,
    pub(crate) origin_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Origin {
    schema_version: u32,
    profile: String,
    command: Envelope,
    generation: String,
    references: BTreeMap<String, lab_core::handoff::PrivateArchiveIdentity>,
}
fn invalid(s: &str) -> LabError {
    LabError::Invalid(s.into())
}
fn need(b: bool, s: &str) -> Result<(), LabError> {
    if b {
        Ok(())
    } else {
        Err(invalid(s))
    }
}
fn hash(b: &[u8]) -> String {
    sagrada_lab::sha256(b)
}
fn record<T: Serialize>(v: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(v).map_err(storage)?)
}
fn parse<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, LabError> {
    serde_json::from_value(lab_core::decode_record_json(b)?)
        .map_err(|_| invalid("exposure control shape differs"))
}
fn profile(p: &str) -> Result<(), LabError> {
    match p {
        core::PRODUCTION_PROFILE => Ok(()),
        core::FIXTURE_PROFILE if cfg!(feature = "activation-test-fixtures") => Ok(()),
        _ => Err(invalid("exposure producer is unsupported by this build")),
    }
}
fn read_private(path: &Path) -> Result<Vec<u8>, LabError> {
    need(path.is_absolute(), "exposure path must be absolute")?;
    let mut at = PathBuf::from("/");
    for part in path.components().skip(1) {
        let std::path::Component::Normal(part) = part else {
            return Err(invalid("exposure path must be normalized"));
        };
        at.push(part);
        need(
            !fs::symlink_metadata(&at)
                .map_err(storage)?
                .file_type()
                .is_symlink(),
            "exposure symlink is forbidden",
        )?;
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(storage)?;
    let before = f.metadata().map_err(storage)?;
    need(
        before.is_file()
            && before.nlink() == 1
            && before.len() <= MAX_CONTROL as u64
            && before.uid() == unsafe { libc::geteuid() }
            && matches!(before.mode() & 0o7777, 0o400 | 0o600),
        "exposure requires a bounded owner-private regular file",
    )?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut f)
        .take(MAX_CONTROL as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(storage)?;
    let after = f.metadata().map_err(storage)?;
    let path_after = fs::symlink_metadata(path).map_err(storage)?;
    need(
        bytes.len() as u64 == before.len()
            && after.dev() == before.dev()
            && after.ino() == before.ino()
            && after.len() == before.len()
            && after.mtime() == before.mtime()
            && after.mtime_nsec() == before.mtime_nsec()
            && after.ctime() == before.ctime()
            && after.ctime_nsec() == before.ctime_nsec()
            && path_after.dev() == before.dev()
            && path_after.ino() == before.ino()
            && !path_after.file_type().is_symlink(),
        "exposure file changed during read",
    )?;
    Ok(bytes)
}
fn pinned(p: &FilePin) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(&p.sha256)?;
    let b = read_private(&p.path)?;
    need(hash(&b) == p.sha256, "exposure enrolled file hash differs")?;
    Ok(b)
}
impl FixedExposureVerifier {
    pub fn load(path: &Path) -> Result<Self, LabError> {
        let bytes = read_private(path)?;
        let config: Config = parse(&bytes)?;
        need(
            config.schema_version == 1 && config.facts.len() <= 256,
            "exposure configuration bounds differ",
        )?;
        profile(&config.profile)?;
        need(
            config.profile != core::PRODUCTION_PROFILE || config.facts.is_empty(),
            "retained production evidence cannot enroll financial facts",
        )?;
        Ok(Self {
            config_pin: FilePin {
                path: path.into(),
                sha256: hash(&bytes),
            },
        })
    }
}
fn put(a: &ArchiveStore, b: &[u8]) -> Result<lab_core::handoff::PrivateArchiveIdentity, LabError> {
    let v = a.put(b).map_err(storage)?;
    Ok(lab_core::handoff::PrivateArchiveIdentity {
        sha256: v.sha256,
        bytes: v.bytes,
    })
}
fn get(
    a: &ArchiveStore,
    p: &lab_core::handoff::PrivateArchiveIdentity,
) -> Result<Vec<u8>, LabError> {
    let b = a.read(&p.sha256).map_err(storage)?;
    need(
        b.len() as u64 == p.bytes,
        "exposure retained object size differs",
    )?;
    Ok(b)
}
/// The auditor's exact raw execution rows were pinned during the opening. This
/// checks the complete original row set, not a new interpretation of the source.
pub(crate) fn verify_source(b: &core::Bindings, a: &ArchiveStore) -> Result<(), LabError> {
    let h: lab_core::handoff::HandoffData =
        serde_json::from_value(b.opening.data.clone()).map_err(storage)?;
    let bytes = a.read(&h.document.source_audit_sha256).map_err(storage)?;
    // The opening's fixed verifier already checked duplicate keys/depth and source
    // schema. The owned content hash is reverified; RawValue preserves old floats.
    let top: BTreeMap<String, Box<RawValue>> = serde_json::from_slice(&bytes).map_err(storage)?;
    let accounting: BTreeMap<String, Box<RawValue>> = serde_json::from_str(
        top.get("accounting")
            .ok_or_else(|| invalid("exposure audit accounting missing"))?
            .get(),
    )
    .map_err(storage)?;
    let rows: Vec<Box<RawValue>> = serde_json::from_str(
        accounting
            .get("executions")
            .ok_or_else(|| invalid("exposure audit execution rows missing"))?
            .get(),
    )
    .map_err(storage)?;
    let mut expected = BTreeMap::new();
    for e in &b.obligations {
        let d: lab_core::handoff::ImportedObligationData =
            serde_json::from_value(e.data.clone()).map_err(storage)?;
        need(
            expected
                .insert(d.source.source_execution_id, d.source.source_rows_sha256)
                .is_none(),
            "duplicate inherited execution",
        )?;
    }
    need(
        rows.len() == expected.len(),
        "exposure audit source row coverage differs",
    )?;
    for row in rows {
        let fields: BTreeMap<String, Box<RawValue>> =
            serde_json::from_str(row.get()).map_err(storage)?;
        let id: String = serde_json::from_str(
            fields
                .get("execution_id")
                .ok_or_else(|| invalid("original execution identity missing"))?
                .get(),
        )
        .map_err(storage)?;
        let digest = expected
            .remove(&id)
            .ok_or_else(|| invalid("unexpected original exposure row"))?;
        need(
            hash(row.get().as_bytes()) == digest,
            "original exposure row identity differs",
        )?;
    }
    need(expected.is_empty(), "incomplete original exposure rows")
}
fn derive(
    b: core::Bindings,
    document: &[u8],
    producer: &str,
    facts: &BTreeMap<String, Vec<u8>>,
    private_objects: Vec<lab_core::handoff::PrivateArchiveIdentity>,
) -> Result<core::Evidence, LabError> {
    profile(producer)?;
    let document: core::MappingDocument = parse(document)?;
    let source = core::source_inventory(&b)?;
    let source_sha = core::digest(&source)?;
    let h: lab_core::handoff::HandoffData =
        serde_json::from_value(b.opening.data.clone()).map_err(storage)?;
    need(
        document.handoff_id == h.handoff_id && document.source_inventory_sha256 == source_sha,
        "exposure mapping source differs",
    )?;
    let release=hash(b"onesesh.fixed.exposure.verifier.v1:retained-unsupported;fixture-only-bound;whole-execution;no-authority");
    let mut used = BTreeSet::new();
    let mut groups = Vec::new();
    for selection in &document.groups {
        let disposition = if producer == core::PRODUCTION_PROFILE {
            need(
                selection.fact_sha256.is_none() && facts.is_empty(),
                "production retained exposure cannot supply a bound",
            )?;
            let fact = hash(&record(
                &json!({"schema_version":1,"profile":core::PRODUCTION_PROFILE,"source_inventory_sha256":source_sha,"group_id":selection.group_id,"execution_ids":selection.execution_ids,"members":selection.members,"reason":"missing_bound_evidence"}),
            )?);
            calc::Disposition::Unsupported {
                evidence: calc::EvidenceBinding {
                    profile: producer.into(),
                    classifier_release_sha256: release.clone(),
                    evidence_sha256: h.document.source_audit_sha256.clone(),
                    fact_sha256: fact,
                },
                reason: calc::UnsupportedReason::MissingBoundEvidence,
            }
        } else {
            let sha = selection
                .fact_sha256
                .as_ref()
                .ok_or_else(|| invalid("fixture fact reference missing"))?;
            need(used.insert(sha.clone()), "fixture fact reused")?;
            let bytes = facts
                .get(sha)
                .ok_or_else(|| invalid("fixture fact absent"))?;
            need(hash(bytes) == *sha, "fixture fact identity differs")?;
            let f: FactDocument = parse(bytes)?;
            need(
                f.schema_version == 1
                    && f.profile == "generated_exposure_fact_v1"
                    && f.handoff_id == document.handoff_id
                    && f.source_inventory_sha256 == source_sha
                    && f.group_id == selection.group_id
                    && f.execution_ids == selection.execution_ids
                    && f.members == selection.members,
                "fixture fact coverage differs",
            )?;
            let evidence = calc::EvidenceBinding {
                profile: producer.into(),
                classifier_release_sha256: release.clone(),
                evidence_sha256: sha.clone(),
                fact_sha256: sha.clone(),
            };
            match f.disposition {
                FixtureDisposition::Bound {
                    basis,
                    upper_nano_usd,
                    valid_from_unix_seconds,
                    valid_until_unix_seconds,
                } => calc::Disposition::Bound {
                    fact: calc::BoundFact {
                        evidence,
                        basis,
                        upper_nano_usd,
                        valid_from_unix_seconds,
                        valid_until_unix_seconds,
                    },
                },
                FixtureDisposition::Unsupported { reason } => {
                    calc::Disposition::Unsupported { evidence, reason }
                }
            }
        };
        groups.push(calc::ExposureGroup {
            group_id: selection.group_id.clone(),
            execution_ids: selection.execution_ids.clone(),
            members: selection.members.clone(),
            disposition,
        });
    }
    need(
        used.len() == facts.len(),
        "unselected fixture facts are forbidden",
    )?;
    Ok(core::Evidence {
        bindings: b,
        document,
        producer_profile: producer.into(),
        groups,
        private_objects,
    })
}
fn coalesce(
    refs: impl IntoIterator<Item = lab_core::handoff::PrivateArchiveIdentity>,
) -> Result<Vec<lab_core::handoff::PrivateArchiveIdentity>, LabError> {
    let mut m = BTreeMap::new();
    for r in refs {
        if let Some(old) = m.insert(r.sha256.clone(), r.clone()) {
            need(old == r, "private identity size differs")?;
        }
    }
    Ok(m.into_values().collect())
}
impl ExposureSnapshot {
    pub fn source_inventory(&self) -> Result<calc::SourceInventory, LabError> {
        core::source_inventory(&self.bindings)
    }
    pub fn verify(self, v: &FixedExposureVerifier) -> Result<VerifiedExposureCommand, LabError> {
        let config_bytes = pinned(&v.config_pin)?;
        let config: Config = parse(&config_bytes)?;
        profile(&config.profile)?;
        need(
            config.schema_version == 1 && config.facts.len() <= 256,
            "exposure config bounds differ",
        )?;
        verify_source(&self.bindings, &self.archives)?;
        let doc = pinned(&config.document)?;
        need(
            hash(&doc) == core::request(&self.command)?.mapping_sha256,
            "exposure selected document differs",
        )?;
        // Require canonical bytes: a single mapping identity has one exact codec.
        let typed: core::MappingDocument = parse(&doc)?;
        need(
            record(&typed)? == doc,
            "exposure document must use the release codec",
        )?;
        let mut references = BTreeMap::new();
        references.insert("config".into(), put(&self.archives, &config_bytes)?);
        references.insert("document".into(), put(&self.archives, &doc)?);
        let mut facts = BTreeMap::new();
        for p in &config.facts {
            let bytes = pinned(p)?;
            need(
                facts.insert(p.sha256.clone(), bytes.clone()).is_none(),
                "duplicate enrolled fact",
            )?;
            references.insert(format!("fact:{}", p.sha256), put(&self.archives, &bytes)?);
        }
        let mut evidence = derive(
            self.bindings.clone(),
            &doc,
            &config.profile,
            &facts,
            coalesce(references.values().cloned())?,
        )?;
        // Validate the complete calculation before publishing an origin proof. No DB
        // state is changed by publication, and commit still checks every captured row.
        let source = core::source_inventory(&self.bindings)?;
        let previous = self
            .bindings
            .previous
            .as_ref()
            .map(|p| serde_json::from_value::<core::ExposureData>(p.data.clone()).map_err(storage))
            .transpose()?;
        calc::calculate(
            &source,
            &evidence.groups,
            previous.as_ref().map(|p| &p.margin_state),
        )
        .map_err(|_| invalid("exposure calculation rejected"))?;
        let origin = Origin {
            schema_version: 1,
            profile: config.profile,
            command: self.command.clone(),
            generation: self.generation.clone(),
            references,
        };
        let origin_ref = put(&self.archives, &record(&origin)?)?;
        evidence.private_objects = coalesce(
            evidence
                .private_objects
                .into_iter()
                .chain(std::iter::once(origin_ref.clone())),
        )?;
        Ok(VerifiedExposureCommand {
            command: self.command,
            generation: self.generation,
            archive_root: self.archives.root().into(),
            committed: CommitEvidence {
                evidence,
                origin_sha256: origin_ref.sha256,
            },
        })
    }
}
pub(crate) fn replay(
    c: &Envelope,
    r: &impl StateReader,
    generation: &str,
    origin_sha: &str,
    a: &ArchiveStore,
) -> Result<lab_core::Transition, LabError> {
    let bytes = a.read(origin_sha).map_err(storage)?;
    let origin: Origin = parse(&bytes)?;
    need(
        record(&origin)? == bytes
            && origin.schema_version == 1
            && origin.command == *c
            && origin.generation == generation,
        "exposure origin attribution differs",
    )?;
    profile(&origin.profile)?;
    let b = core::capture(c, r)?;
    verify_source(&b, a)?;
    let get_named = |name: &str| -> Result<Vec<u8>, LabError> {
        get(
            a,
            origin
                .references
                .get(name)
                .ok_or_else(|| invalid("exposure origin reference missing"))?,
        )
    };
    let config: Config = parse(&get_named("config")?)?;
    need(
        config.schema_version == 1 && config.profile == origin.profile && config.facts.len() <= 256,
        "retained exposure profile differs",
    )?;
    let doc = get_named("document")?;
    need(
        hash(&doc) == core::request(c)?.mapping_sha256 && hash(&doc) == config.document.sha256,
        "retained exposure document differs",
    )?;
    let mut facts = BTreeMap::new();
    for f in &config.facts {
        let bytes = get_named(&format!("fact:{}", f.sha256))?;
        need(
            hash(&bytes) == f.sha256 && facts.insert(f.sha256.clone(), bytes).is_none(),
            "retained exposure fact differs",
        )?;
    }
    need(
        origin.references.len() == 2 + facts.len(),
        "unexpected exposure origin references",
    )?;
    let refs = coalesce(origin.references.values().cloned().chain(std::iter::once(
        lab_core::handoff::PrivateArchiveIdentity {
            sha256: origin_sha.into(),
            bytes: bytes.len() as u64,
        },
    )))?;
    core::decide(c, r, &derive(b, &doc, &origin.profile, &facts, refs)?)
}
impl Store {
    pub fn exposure_admission(&self, c: &Envelope) -> Result<ExposureAdmission, LabError> {
        lab_core::validate_envelope(c)?;
        need(core::is_command(&c.command_type), "not an exposure command")?;
        if let Some(receipt) = self.receipt(&c.command_id)? {
            if receipt.request_hash != request_hash(c)? {
                return Err(LabError::Conflict("command identity differs".into()));
            }
            return Ok(ExposureAdmission::Retained(receipt));
        }
        let info = self.info()?;
        if c.expected_head.as_ref().is_some_and(|h| h != &info.head) {
            return Err(LabError::Conflict("expected head changed".into()));
        }
        Ok(ExposureAdmission::Pending(ExposureSnapshot {
            command: c.clone(),
            generation: info.generation,
            bindings: core::capture(c, &SqlReader(&self.connection))?,
            archives: self.private_archives.clone(),
        }))
    }
    pub fn execute_exposure(
        &mut self,
        v: VerifiedExposureCommand,
    ) -> Result<crate::Receipt, LabError> {
        need(
            v.generation == self.info()?.generation
                && v.archive_root == self.private_archives.root(),
            "exposure proof belongs to another Store",
        )?;
        if let Some(receipt) = self.receipt(&v.command.command_id)? {
            if receipt.request_hash != request_hash(&v.command)? {
                return Err(LabError::Conflict("command identity differs".into()));
            }
            return Ok(receipt);
        }
        let replayed = replay(
            &v.command,
            &SqlReader(&self.connection),
            &v.generation,
            &v.committed.origin_sha256,
            &self.private_archives,
        )?;
        let direct = core::decide(
            &v.command,
            &SqlReader(&self.connection),
            &v.committed.evidence,
        )?;
        need(replayed == direct, "retained exposure proof differs")?;
        self.execute_exposure_bound(&v.command, &v.committed)
    }
}
/// Sample once for the authoritative event. Replay uses this retained value,
/// never the wall clock. Read/receipt/collection paths do not call this helper.
pub(crate) fn checked_now(r: &impl StateReader, c: &Envelope) -> Result<Option<u64>, LabError> {
    let Some(w) = core::new_work_window(r, c)? else {
        return Ok(None);
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(storage)?
        .as_secs();
    core::check_time(&w, now)?;
    Ok(Some(now))
}
pub(crate) fn replay_time(
    r: &impl StateReader,
    c: &Envelope,
    when: Option<u64>,
) -> Result<(), LabError> {
    match (core::new_work_window(r, c)?, when) {
        (None, None) => Ok(()),
        (Some(w), Some(t)) => core::check_time(&w, t),
        _ => Err(storage("exposure time attribution differs")),
    }
}
/// Anchor before sampling the clock, so processing delay never renews a bound.
pub(crate) fn start_deadline(
    r: &impl StateReader,
    c: &Envelope,
) -> Result<Option<Instant>, LabError> {
    let Some(w) = core::new_work_window(r, c)? else {
        return Ok(None);
    };
    let anchor = Instant::now();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(storage)?;
    core::check_time(&w, now.as_secs())?;
    let remaining = Duration::from_secs(w.valid_until_unix_seconds())
        .checked_sub(now)
        .ok_or_else(|| invalid("exposure bound expired"))?;
    let deadline = anchor
        .checked_add(remaining)
        .ok_or_else(|| invalid("exposure deadline exceeds monotonic clock"))?;
    need(Instant::now() < deadline, "exposure observation expired")?;
    Ok(Some(deadline))
}
