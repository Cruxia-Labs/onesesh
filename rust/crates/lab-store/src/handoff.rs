//! Fixed-verifier snapshot custody and immutable bookkeeping admission.
//! No provider, legacy writer, automatic export on replay or operational grant.
use crate::{request_hash, storage, Store};
use lab_accounting::{Authority, IndexedBudget, Money};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{handoff as core, Entity, Envelope, LabError, StateReader, Transition};
use serde::{
    de::{MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::{json, value::RawValue};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub struct ArchiveCheck {
    pub exported: Vec<u8>,
    pub audit: Vec<u8>,
    pub manifest: Vec<u8>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VerifierProfile {
    pub verifier_sha256: String,
    pub target_release_sha256: String,
}
pub enum HandoffAdmission {
    Retained(crate::Receipt),
    Pending(HandoffSnapshot),
}
pub struct HandoffSnapshot {
    command: Envelope,
    generation: String,
    document: core::HandoffDocument,
    private: ArtifactStore,
    archives: ArchiveStore,
}
pub struct VerifiedHandoffCommand {
    command: Envelope,
    generation: String,
    private_root: PathBuf,
    archive_root: PathBuf,
    committed: CommitEvidence,
}
pub(crate) struct CommitEvidence {
    pub(crate) evidence: core::Evidence,
    pub(crate) origin_sha256: String,
    pub(crate) origin_bytes: u64,
    pub(crate) manifest_sha256: String,
    pub(crate) manifest_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct OriginReceipt {
    schema_version: u32,
    profile: String,
    command_id: String,
    request_hash: String,
    generation: String,
    target_identity_sha256: String,
    handoff_sha256: String,
    verifier: VerifierProfile,
    manifest_sha256: String,
    manifest_bytes: u64,
}
fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn require(value: bool, message: &str) -> Result<(), LabError> {
    if value {
        Ok(())
    } else {
        Err(invalid(message))
    }
}
fn require_current(value: bool, message: &str) -> Result<(), LabError> {
    if value {
        Ok(())
    } else {
        Err(LabError::Conflict(message.into()))
    }
}
fn hash(bytes: &[u8]) -> String {
    sagrada_lab::sha256(bytes)
}
fn record(value: &impl Serialize) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(value).map_err(storage)?)
}
pub fn target_identity(generation: &str) -> Result<String, LabError> {
    Ok(hash(&lab_core::canonical_bytes(
        &json!({"schema":"onesesh.handoff.target.v1",
        "generation":generation,"genesis_head":core::target_genesis(generation)?}),
    )?))
}
pub fn source_identity(
    initial_event_id: &str,
    initial_event_hash: &str,
    storage_schema_sha256: &str,
) -> Result<String, LabError> {
    lab_core::validate_digest(initial_event_hash)?;
    lab_core::validate_digest(storage_schema_sha256)?;
    require(
        !initial_event_id.is_empty()
            && initial_event_id.len() <= 256
            && !initial_event_id.contains('\0'),
        "source initialization identity invalid",
    )?;
    Ok(hash(&lab_core::canonical_bytes(
        &json!({"schema":"onesesh.legacy.authority.v1",
        "initial_event_id":initial_event_id,"initial_event_hash":initial_event_hash,
        "storage_schema_sha256":storage_schema_sha256}),
    )?))
}

// Raw tokens preserve audit aggregates wider than i64, original float timestamp
// lexemes and private payload identities. Amounts are never parsed through f64.
struct UniqueObject(BTreeMap<String, Box<RawValue>>);
impl<'de> Deserialize<'de> for UniqueObject {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = UniqueObject;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("unique object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut values = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(serde::de::Error::custom("duplicate key"));
                    }
                    values.insert(key, map.next_value::<Box<RawValue>>()?);
                }
                Ok(UniqueObject(values))
            }
        }
        decoder.deserialize_map(V)
    }
}
type Object = BTreeMap<String, Box<RawValue>>;
fn object(raw: &RawValue) -> Result<Object, LabError> {
    serde_json::from_str::<UniqueObject>(raw.get())
        .map(|v| v.0)
        .map_err(|_| invalid("snapshot report object invalid"))
}
fn array(raw: &RawValue) -> Result<Vec<Box<RawValue>>, LabError> {
    serde_json::from_str(raw.get()).map_err(|_| invalid("snapshot report array invalid"))
}
fn raw<'a>(value: &'a Object, name: &str) -> Result<&'a RawValue, LabError> {
    value
        .get(name)
        .map(|v| v.as_ref())
        .ok_or_else(|| invalid("snapshot report field missing"))
}
fn text(value: &Object, name: &str) -> Result<String, LabError> {
    serde_json::from_str(raw(value, name)?.get())
        .map_err(|_| invalid("snapshot report text invalid"))
}
fn integer(value: &Object, name: &str) -> Result<i128, LabError> {
    let raw = raw(value, name)?.get();
    let parsed = raw
        .parse::<i128>()
        .map_err(|_| invalid("snapshot amount must be exact integer"))?;
    require(
        parsed.to_string() == raw,
        "snapshot amount must be canonical integer",
    )?;
    Ok(parsed)
}
fn unsigned(value: &Object, name: &str) -> Result<u64, LabError> {
    u64::try_from(integer(value, name)?).map_err(|_| invalid("snapshot unsigned field invalid"))
}
fn money(value: &Object, name: &str) -> Result<Money, LabError> {
    Money::new(
        i64::try_from(integer(value, name)?)
            .map_err(|_| invalid("snapshot amount exceeds bound"))?,
    )
    .map_err(storage)
}
fn nullable_money(value: &Object, name: &str) -> Result<Option<Money>, LabError> {
    if raw(value, name)?.get() == "null" {
        Ok(None)
    } else {
        money(value, name).map(Some)
    }
}
fn nullable_text(value: &Object, name: &str) -> Result<Option<String>, LabError> {
    if raw(value, name)?.get() == "null" {
        Ok(None)
    } else {
        text(value, name).map(Some)
    }
}
fn boolean(value: &Object, name: &str) -> Result<bool, LabError> {
    serde_json::from_str(raw(value, name)?.get())
        .map_err(|_| invalid("snapshot report boolean invalid"))
}
fn exact(value: &Object, names: &[&str]) -> Result<(), LabError> {
    let expected: BTreeSet<_> = names.iter().copied().collect();
    require(
        value.keys().map(String::as_str).collect::<BTreeSet<_>>() == expected,
        "snapshot report fields differ",
    )
}
fn validate_tree(raw: &RawValue, depth: usize) -> Result<(), LabError> {
    require(depth <= 80, "snapshot report nesting exceeded")?;
    match raw.get().as_bytes().first() {
        Some(b'{') => {
            for value in object(raw)?.values() {
                validate_tree(value, depth + 1)?;
            }
        }
        Some(b'[') => {
            for value in array(raw)? {
                validate_tree(&value, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn document(bytes: &[u8], maximum: usize) -> Result<Object, LabError> {
    require(
        !bytes.is_empty() && bytes.len() <= maximum,
        "snapshot report size bound",
    )?;
    let value: Box<RawValue> =
        serde_json::from_slice(bytes).map_err(|_| invalid("snapshot report JSON invalid"))?;
    validate_tree(&value, 0)?;
    object(&value)
}
fn decode_handoff(bytes: &[u8]) -> Result<core::HandoffDocument, LabError> {
    let document: core::HandoffDocument =
        serde_json::from_value(lab_core::decode_record_json(bytes)?).map_err(storage)?;
    core::validate_document(&document)?;
    require(
        record(&document)? == bytes,
        "handoff document must use exact canonical codec",
    )?;
    Ok(document)
}
fn check_ref(parent: &Object, field: &str, filename: &str, bytes: &[u8]) -> Result<(), LabError> {
    let reference = object(raw(parent, field)?)?;
    require(
        text(&reference, "filename")? == filename
            && text(&reference, "sha256")? == hash(bytes)
            && unsigned(&reference, "size_bytes")? == bytes.len() as u64,
        "snapshot export content reference changed",
    )
}

fn derive(
    document_bytes: &[u8],
    original: &[u8],
    check: &ArchiveCheck,
    profile: &VerifierProfile,
) -> Result<core::Evidence, LabError> {
    let d = decode_handoff(document_bytes)?;
    lab_core::validate_digest(&profile.verifier_sha256)?;
    lab_core::validate_digest(&profile.target_release_sha256)?;
    require(
        d.verifier_sha256 == profile.verifier_sha256
            && d.target_release_sha256 == profile.target_release_sha256,
        "configured verifier or target release differs",
    )?;
    require(
        d.target_store_identity_sha256 == target_identity(&d.target_generation)?,
        "target identity differs",
    )?;
    require(
        original.len() >= 100
            && original.len() <= lab_artifacts::MAX_ARCHIVE_BYTES
            && hash(original) == d.source_original_sha256
            && check.exported.len() >= 100
            && check.exported.len() <= lab_artifacts::MAX_ARCHIVE_BYTES
            && hash(&check.exported) == d.source_export_sha256
            && hash(&check.audit) == d.source_audit_sha256,
        "snapshot original/export/audit digest differs",
    )?;
    require(
        &original[..16] == b"SQLite format 3\0"
            && &check.exported[..16] == b"SQLite format 3\0"
            && &check.exported[18..20] == b"\x01\x01",
        "snapshot source/export header invalid",
    )?;
    let manifest = document(&check.manifest, 64 * 1024)?;
    exact(
        &manifest,
        &[
            "schema_version",
            "profile",
            "private",
            "source",
            "derivative",
            "audit",
            "intent",
            "source_storage_schema_sha256",
            "source_codec",
            "logical_database_sha256",
            "source_event_head",
            "source_event_count",
            "source_initial_event_id",
            "source_initial_event_hash",
            "sqlite_version",
            "checks",
            "trust",
            "limitations",
        ],
    )?;
    require(
        integer(&manifest, "schema_version")? == 1
            && text(&manifest, "profile")? == "legacy_snapshot_export_v1"
            && boolean(&manifest, "private")?,
        "snapshot export profile differs",
    )?;
    check_ref(&manifest, "source", "original.sqlite3", original)?;
    check_ref(&manifest, "derivative", "logical.sqlite3", &check.exported)?;
    check_ref(&manifest, "audit", "audit.json", &check.audit)?;
    let source = object(raw(&manifest, "source")?)?;
    require(
        text(&source, "journal_header")? == format!("{:02x}{:02x}", original[18], original[19]),
        "original journal identity differs",
    )?;
    require(
        text(&object(raw(&manifest, "derivative")?)?, "journal_mode")? == "delete",
        "export mode differs",
    )?;
    require(
        text(&manifest, "source_storage_schema_sha256")? == d.source_schema_sha256
            && text(&manifest, "source_codec")? == d.source_codec
            && text(&manifest, "logical_database_sha256")? == d.source_logical_sha256
            && text(&manifest, "source_event_head")? == d.source_head
            && unsigned(&manifest, "source_event_count")? == d.source_sequence
            && source_identity(
                &text(&manifest, "source_initial_event_id")?,
                &text(&manifest, "source_initial_event_hash")?,
                &d.source_schema_sha256,
            )? == d.source_authority_sha256,
        "snapshot source lineage differs",
    )?;
    let checks = object(raw(&manifest, "checks")?)?;
    exact(
        &checks,
        &[
            "original_bytes_retained",
            "source_opened_readonly_immutable",
            "logical_identity_equal",
            "event_head_equal",
            "no_sidecars_observed_in_export_tree",
        ],
    )?;
    for key in checks.keys() {
        require(
            boolean(&checks, key)?,
            "snapshot export integrity check absent",
        )?;
    }
    let trust = object(raw(&manifest, "trust")?)?;
    exact(
        &trust,
        &[
            "source_authenticated",
            "source_latest_state_verified",
            "external_wal_absence_verified",
            "relational_state_replayed",
            "registered_artifact_contents_verified",
            "fence_verified",
            "authority_activated",
            "dispatch_authorized",
        ],
    )?;
    for key in trust.keys() {
        require(
            !boolean(&trust, key)?,
            "snapshot export overclaims qualification",
        )?;
    }

    let audit = document(&check.audit, 64 * 1024 * 1024)?;
    exact(
        &audit,
        &[
            "schema_version",
            "profile",
            "private",
            "database_sha256",
            "database_bytes",
            "logical_database_sha256",
            "source",
            "tables",
            "accounting",
            "occupancy",
            "artifacts",
            "meta",
            "unresolved",
            "trust",
            "limitations",
        ],
    )?;
    require(
        integer(&audit, "schema_version")? == 1
            && text(&audit, "profile")? == "legacy_authority_snapshot_audit_v1"
            && boolean(&audit, "private")?
            && text(&audit, "database_sha256")? == d.source_export_sha256
            && unsigned(&audit, "database_bytes")? == check.exported.len() as u64
            && text(&audit, "logical_database_sha256")? == d.source_logical_sha256,
        "snapshot audit identity differs",
    )?;
    let audit_source = object(raw(&audit, "source")?)?;
    require(
        integer(&audit_source, "schema_version")? == 1
            && text(&audit_source, "storage_schema_sha256")? == d.source_schema_sha256
            && text(&audit_source, "codec")? == d.source_codec
            && text(&audit_source, "event_head")? == d.source_head
            && unsigned(&audit_source, "event_count")? == d.source_sequence,
        "snapshot audit source differs",
    )?;
    let trust = object(raw(&audit, "trust")?)?;
    exact(
        &trust,
        &[
            "database_hash_matched",
            "sqlite_integrity_verified",
            "fixed_schema_verified",
            "original_event_chain_verified",
            "source_authenticated",
            "relational_state_replayed",
            "artifact_contents_verified",
            "external_liabilities_complete",
            "fence_verified",
            "authority_activated",
            "dispatch_authorized",
        ],
    )?;
    for key in trust.keys() {
        require(
            boolean(&trust, key)?
                == matches!(
                    key.as_str(),
                    "database_hash_matched"
                        | "sqlite_integrity_verified"
                        | "fixed_schema_verified"
                        | "original_event_chain_verified"
                ),
            "snapshot audit trust differs",
        )?;
    }
    let accounting = object(raw(&audit, "accounting")?)?;
    require(
        !boolean(&accounting, "spendable_authority_installed")?,
        "snapshot audit activated authority",
    )?;
    let authority = Authority::new(
        money(&accounting, "ceiling_nano_usd")?,
        money(&accounting, "released_nano_usd")?,
    )
    .map_err(storage)?;
    let artifacts = object(raw(&audit, "artifacts")?)?;
    require(
        !boolean(&artifacts, "file_presence_verified")?
            && !boolean(&artifacts, "content_bytes_verified")?,
        "snapshot artifact inventory overclaims custody",
    )?;
    let artifact_inventory = hash(raw(&artifacts, "inventory")?.get().as_bytes());
    let mut executions = vec![];
    let rows = array(raw(&accounting, "executions")?)?;
    require(
        rows.len() <= core::MAX_EXECUTIONS,
        "opening execution count exceeded",
    )?;
    for row in rows {
        let value = object(&row)?;
        let mut attempts = vec![];
        for item in array(raw(&value, "attempts")?)? {
            let attempt = object(&item)?;
            attempts.push(core::ImportedAttemptInput {
                source_attempt_id: text(&attempt, "attempt_id")?,
                ordinal: u32::try_from(unsigned(&attempt, "ordinal")?).map_err(storage)?,
                source_status: text(&attempt, "status")?,
                reservation_nano_usd: money(&attempt, "reservation_nano_usd")?,
                settled: boolean(&attempt, "settled")?,
                known_cost_nano_usd: nullable_money(&attempt, "known_cost_nano_usd")?,
                receipt_inventory_sha256: hash(raw(&attempt, "outcome_ids")?.get().as_bytes()),
            });
        }
        executions.push(core::ImportedExecutionInput {
            source_execution_id: text(&value, "execution_id")?,
            source_rows_sha256: hash(row.get().as_bytes()),
            source_resource: text(&value, "resource")?,
            source_status: text(&value, "status")?,
            original_reservation_nano_usd: money(&value, "original_reservation_nano_usd")?,
            reservation_nano_usd: money(&value, "reservation_nano_usd")?,
            settled_spend_nano_usd: nullable_money(&value, "settled_spend_nano_usd")?,
            needs_reconciliation: boolean(&value, "needs_reconciliation")?,
            accepted_result_id: nullable_text(&value, "accepted_result_id")?,
            replication_of: nullable_text(&value, "replication_of")?,
            artifact_references_sha256: artifact_inventory.clone(),
            attempts,
        });
    }
    let mut private_objects = BTreeMap::from([
        (hash(original), original.len() as u64),
        (hash(&check.exported), check.exported.len() as u64),
        (hash(&check.audit), check.audit.len() as u64),
    ]);
    private_objects.insert(hash(document_bytes), document_bytes.len() as u64);
    let evidence = core::Evidence {
        handoff_sha256: hash(document_bytes),
        document: d,
        opening: core::OpeningInput {
            authority,
            executions,
            restrictions: core::RestrictionsInput {
                target_inventory_sha256: hash(raw(&audit, "meta")?.get().as_bytes()),
                mapping_evidence_sha256: None,
                blocked_resource_classes: vec![],
                all_new_effects_blocked: true,
                unresolved_external_liabilities: true,
            },
        },
        private_objects: private_objects
            .into_iter()
            .map(|(sha256, bytes)| core::PrivateArchiveIdentity { sha256, bytes })
            .collect(),
    };
    let derived = core::validate_evidence(&evidence)?;
    let totals =
        lab_accounting::indexed_budget_totals(&evidence.opening.authority, &derived.totals)
            .map_err(storage)?;
    for (name, expected) in [
        (
            "nominal_hold_nano_usd",
            derived.totals.nominal_reservation_nano_usd.get(),
        ),
        (
            "effective_hold_nano_usd",
            derived.totals.reserved_nano_usd.get(),
        ),
        (
            "settled_debit_nano_usd",
            derived.totals.spent_nano_usd.get(),
        ),
        ("available_nano_usd", totals.available_nano_usd.get()),
        (
            "unreserved_liability_nano_usd",
            totals.unreserved_liability_nano_usd.get(),
        ),
    ] {
        require(
            integer(&accounting, name)? == expected,
            "snapshot accounting differs from complete original attempts",
        )?;
    }
    let occupancy = object(raw(&audit, "occupancy")?)?;
    for (resource, expected) in &derived.capacities {
        let entry = object(raw(&occupancy, resource.as_str())?)?;
        require(
            unsigned(&entry, "active_count")? == expected.len() as u64,
            "snapshot active capacity differs",
        )?;
    }
    Ok(evidence)
}

/// Reuse the original raw-token parser for one already imported audit row.
/// This does not rerun the historical auditor or inspect an external outcome.
/// Returned bytes are the exact complete JSON row, not a reserialization.
pub(crate) fn selected_retained_audit_row(
    bytes: &[u8], original: &core::ImportedObligationData, source_attempt_id: &str,
) -> Result<Vec<u8>, LabError> {
    let audit = document(bytes, lab_artifacts::MAX_ARCHIVE_BYTES)?;
    let accounting = object(raw(&audit, "accounting")?)?;
    let artifacts = object(raw(&audit, "artifacts")?)?;
    require(hash(raw(&artifacts, "inventory")?.get().as_bytes())
        == original.source.artifact_references_sha256, "retained inventory identity differs")?;
    let rows = array(raw(&accounting, "executions")?)?;
    require(rows.len() <= core::MAX_EXECUTIONS, "retained execution count exceeded")?;
    let mut selected = None;
    for row in rows {
        let value = object(&row)?;
        if text(&value, "execution_id")? != original.source.source_execution_id { continue; }
        require(selected.is_none() && hash(row.get().as_bytes()) == original.source.source_rows_sha256,
            "retained source row differs or repeats")?;
        let attempts = array(raw(&value, "attempts")?)?;
        require(attempts.len() <= core::MAX_ATTEMPTS_PER_EXECUTION, "retained attempt count exceeded")?;
        let mut matches = 0;
        for item in attempts {
            let a = object(&item)?;
            if text(&a, "attempt_id")? != source_attempt_id { continue; }
            matches += 1;
            let expected = original.source.attempts.iter().find(|a| a.source_attempt_id == source_attempt_id)
                .ok_or_else(|| invalid("selected imported attempt missing"))?;
            require(expected.receipt_inventory_sha256 == hash(raw(&a, "outcome_ids")?.get().as_bytes()),
                "retained attempt inventory differs")?;
        }
        require(matches == 1, "retained selected attempt missing or repeated")?;
        selected = Some(row.get().as_bytes().to_vec());
    }
    selected.ok_or_else(|| invalid("retained selected source row missing"))
}

fn origin_bytes(
    command: &Envelope,
    generation: &str,
    handoff_sha: &str,
    profile: &VerifierProfile,
    manifest: &[u8],
) -> Result<Vec<u8>, LabError> {
    record(&OriginReceipt {
        schema_version: 1,
        profile: "fixed_legacy_opening_origin_v1".into(),
        command_id: command.command_id.clone(),
        request_hash: request_hash(command)?,
        generation: generation.into(),
        target_identity_sha256: target_identity(generation)?,
        handoff_sha256: handoff_sha.into(),
        verifier: profile.clone(),
        manifest_sha256: hash(manifest),
        manifest_bytes: manifest.len() as u64,
    })
}

impl HandoffSnapshot {
    pub fn verify<F>(
        self,
        profile: &VerifierProfile,
        verifier: F,
    ) -> Result<VerifiedHandoffCommand, LabError>
    where
        F: FnOnce(&[u8], &core::HandoffDocument) -> Result<ArchiveCheck, LabError>,
    {
        require(
            self.document.verifier_sha256 == profile.verifier_sha256
                && self.document.target_release_sha256 == profile.target_release_sha256,
            "handoff configuration differs before local verification",
        )?;
        let document_bytes = self
            .private
            .read(&core::request(&self.command)?.handoff_sha256)
            .map_err(storage)?;
        require(
            decode_handoff(&document_bytes)? == self.document,
            "staged handoff changed",
        )?;
        let original = self
            .archives
            .read(&self.document.source_original_sha256)
            .map_err(storage)?;
        let check = verifier(&original, &self.document)?;
        let evidence = derive(&document_bytes, &original, &check, profile)?;
        self.archives.put(&check.exported).map_err(storage)?;
        self.archives.put(&check.audit).map_err(storage)?;
        self.private.put(&check.manifest).map_err(storage)?;
        let receipt = origin_bytes(
            &self.command,
            &self.generation,
            &evidence.handoff_sha256,
            profile,
            &check.manifest,
        )?;
        let receipt_ref = self.private.put(&receipt).map_err(storage)?;
        Ok(VerifiedHandoffCommand {
            command: self.command,
            generation: self.generation,
            private_root: self.private.root().to_path_buf(),
            archive_root: self.archives.root().to_path_buf(),
            committed: CommitEvidence {
                evidence,
                origin_sha256: receipt_ref.sha256,
                origin_bytes: receipt_ref.bytes,
                manifest_sha256: hash(&check.manifest),
                manifest_bytes: check.manifest.len() as u64,
            },
        })
    }
}
impl VerifiedHandoffCommand {
    pub fn release_sha256(&self) -> &str {
        &self.committed.evidence.document.target_release_sha256
    }
}
impl Store {
    pub fn stage_handoff(
        &self,
        document_bytes: &[u8],
        original_bytes: &[u8],
    ) -> Result<(), LabError> {
        let d = decode_handoff(document_bytes)?;
        let info = self.info()?;
        require_current(
            info.sequence == 0
                && info.head == core::target_genesis(&info.generation)?
                && d.target_generation == info.generation
                && d.target_store_identity_sha256 == target_identity(&info.generation)?,
            "handoff target is not its exact empty generation",
        )?;
        require(
            hash(original_bytes) == d.source_original_sha256,
            "original snapshot digest differs",
        )?;
        self.private_archives.put(original_bytes).map_err(storage)?;
        self.private_artifacts
            .put(document_bytes)
            .map_err(storage)?;
        Ok(())
    }
    pub fn handoff_retained(&self, command: &Envelope) -> Result<Option<crate::Receipt>, LabError> {
        lab_core::validate_envelope(command)?;
        core::validate(command)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            require_current(
                receipt.request_hash == request_hash(command)?,
                "handoff command identity changed",
            )?;
            return Ok(Some(receipt));
        }
        Ok(None)
    }
    pub fn handoff_admission(&self, command: &Envelope) -> Result<HandoffAdmission, LabError> {
        if let Some(receipt) = self.handoff_retained(command)? {
            return Ok(HandoffAdmission::Retained(receipt));
        }
        let info = self.info()?;
        require_current(
            info.sequence == 0
                && info.head == core::target_genesis(&info.generation)?
                && command.expected_head.as_ref() == Some(&info.head),
            "handoff requires exact empty target",
        )?;
        let request = core::request(command)?;
        let bytes = self
            .private_artifacts
            .read(&request.handoff_sha256)
            .map_err(storage)?;
        let d = decode_handoff(&bytes)?;
        require_current(
            d.target_generation == info.generation
                && d.target_store_identity_sha256 == target_identity(&info.generation)?,
            "handoff target differs",
        )?;
        Ok(HandoffAdmission::Pending(HandoffSnapshot {
            command: command.clone(),
            generation: info.generation,
            document: d,
            private: self.private_artifacts.clone(),
            archives: self.private_archives.clone(),
        }))
    }
    pub fn execute_handoff(
        &mut self,
        verified: VerifiedHandoffCommand,
    ) -> Result<crate::Receipt, LabError> {
        require_current(
            self.info()?.generation == verified.generation
                && self.private_artifacts.root() == verified.private_root
                && self.private_archives.root() == verified.archive_root,
            "handoff capability belongs to another store",
        )?;
        if let Some(receipt) = self.handoff_retained(&verified.command)? {
            return Ok(receipt);
        }
        // Recheck custody outside the writer. Artifacts have exclusive owner
        // immutable publication; no malicious same-UID mutator is assumed.
        let retained = retained(
            &verified.command,
            &verified.generation,
            &verified.committed.origin_sha256,
            &self.private_artifacts,
            &self.private_archives,
        )?;
        require(
            retained.evidence == verified.committed.evidence,
            "handoff verified custody changed",
        )?;
        self.execute_handoff_bound(&verified.command, &retained)
    }
}

fn retained(
    command: &Envelope,
    generation: &str,
    origin_sha: &str,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<CommitEvidence, LabError> {
    let receipt_bytes = private.read(origin_sha).map_err(storage)?;
    let receipt: OriginReceipt =
        serde_json::from_value(lab_core::decode_record_json(&receipt_bytes)?).map_err(storage)?;
    let handoff_sha = core::request(command)?.handoff_sha256;
    let document_bytes = private.read(&handoff_sha).map_err(storage)?;
    let d = decode_handoff(&document_bytes)?;
    let check = ArchiveCheck {
        exported: archives.read(&d.source_export_sha256).map_err(storage)?,
        audit: archives.read(&d.source_audit_sha256).map_err(storage)?,
        manifest: private.read(&receipt.manifest_sha256).map_err(storage)?,
    };
    require(
        origin_bytes(
            command,
            generation,
            &handoff_sha,
            &receipt.verifier,
            &check.manifest,
        )? == receipt_bytes
            && receipt.manifest_bytes == check.manifest.len() as u64,
        "retained verifier origin changed",
    )?;
    let original = archives.read(&d.source_original_sha256).map_err(storage)?;
    let evidence = derive(&document_bytes, &original, &check, &receipt.verifier)?;
    require(
        d.target_generation == generation
            && d.target_store_identity_sha256 == target_identity(generation)?,
        "retained target differs",
    )?;
    Ok(CommitEvidence {
        evidence,
        origin_sha256: origin_sha.into(),
        origin_bytes: receipt_bytes.len() as u64,
        manifest_sha256: receipt.manifest_sha256,
        manifest_bytes: receipt.manifest_bytes,
    })
}
pub(crate) fn transition(
    command: &Envelope,
    reader: &impl StateReader,
    evidence: &CommitEvidence,
) -> Result<Transition, LabError> {
    let mut transition = core::decide(command, reader, &evidence.evidence)?;
    for (sha256, bytes) in [
        (&evidence.manifest_sha256, evidence.manifest_bytes),
        (&evidence.origin_sha256, evidence.origin_bytes),
    ] {
        let key = format!("private_archive:{sha256}");
        require(
            reader.entity(&key)?.is_none() && !transition.writes.iter().any(|row| row.key == key),
            "handoff origin artifact identity collision",
        )?;
        transition.writes.push(Entity {
            key,
            version: 1,
            kind: "private_archive".into(),
            data: serde_json::to_value(core::PrivateArchiveData {
                sha256: sha256.clone(),
                bytes,
                classification: "legacy_private_archive_v1".into(),
            })
            .map_err(storage)?,
        });
    }
    Ok(transition)
}
pub(crate) fn replay(
    command: &Envelope,
    reader: &impl StateReader,
    generation: &str,
    origin_sha: &str,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<Transition, LabError> {
    let evidence = retained(command, generation, origin_sha, private, archives)?;
    transition(command, reader, &evidence)
}

pub(crate) fn audit_index(
    reader: &impl StateReader,
    entities: &BTreeMap<String, Entity>,
) -> Result<(), LabError> {
    let Some(opening) = core::audit_opening(reader)? else {
        return Ok(());
    };
    let (_, current) = core::current(reader)?.ok_or_else(|| invalid("handoff current absent"))?;
    let mut totals: IndexedBudget = opening;
    for entity in entities
        .values()
        .filter(|entity| entity.kind == "execution")
    {
        let data: lab_core::execution::ExecutionData =
            serde_json::from_value(entity.data.clone()).map_err(storage)?;
        require(
            data.budget_id == current.document.budget_id,
            "native execution uses another handoff budget",
        )?;
        totals = lab_accounting::replace_contribution(
            &totals,
            None,
            Some(&lab_accounting::execution_contribution(&data.ledger).map_err(storage)?),
        )
        .map_err(storage)?;
    }
    if let Some(check) = lab_core::olmo_image_cpu::current(reader)? { totals = check.add_contributions(totals)?; }
    if let Some(setup)=lab_core::olmo_setup::current(reader)?{totals=setup.add_contributions(totals)?;}
    totals=lab_core::olmo_path_operation::add_contribution(reader,totals)?;
    totals=lab_core::qwen_volume::add_contributions(reader,totals)?;
    // Exposure reserve is a separate monotonic index contribution. The original
    // opening and every native execution retain their own exact D/H identities.
    if let Some((_, _, exposure)) = lab_core::exposure::current(reader)? {
        let supplement = exposure
            .margin_state
            .supplemental_nano_usd()
            .map_err(storage)?;
        let reserved = totals
            .reserved_nano_usd
            .get()
            .checked_add(supplement.get())
            .ok_or_else(|| storage("exposure reserve index overflow"))?;
        totals.reserved_nano_usd =
            lab_accounting::Total::try_from(reserved.to_string()).map_err(storage)?;
    }
    let (_, budget) = lab_core::execution::budget(reader, &current.document.budget_id)?;
    require(
        totals == budget.totals,
        "budget index differs from opening, native contributions and exposure reserve",
    )
}
