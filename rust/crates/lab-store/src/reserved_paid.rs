//! Staged fixed-source paid enrollment and provisioning custody.
//! No SDK client or cost upper-bound inference is supplied. The separate fixed
//! installed risk-policy issuer requires actual source and allocation custody.
use crate::{read_info, request_hash, storage, Store};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{execution as ex, reserved_paid as core, Entity, Envelope, LabError, StateReader};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Instant;
pub use crate::provisioning_cost::{FixedCostPolicyVerifier, InstalledCostPolicyVerifier};

fn invalid(text: &str) -> LabError { LabError::Invalid(text.into()) }
fn record(v: &impl Serialize) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(v).map_err(storage)?)
}
fn reference(a: &ArchiveStore, raw: &[u8]) -> Result<lab_core::remote::ObjectRef, LabError> {
    let p = a.put(raw).map_err(storage)?;
    Ok(lab_core::remote::ObjectRef { sha256: p.sha256, size_bytes: p.bytes })
}
fn retained(a: &ArchiveStore, p: &lab_core::remote::ObjectRef) -> Result<Vec<u8>, LabError> {
    let raw = a.read(&p.sha256).map_err(storage)?;
    if raw.len() as u64 != p.size_bytes { return Err(invalid("paid original length differs")); }
    Ok(raw)
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Qualification {
    producer_profile: String,
    document_sha256: String,
    cost_policy_sha256: String,
    sender_config_sha256: String,
    account_reference: String,
    qualification_original: lab_core::remote::ObjectRef,
}
/// Opaque source capability, deliberately not serializable/deserializable or
/// constructible from an HTTP request, a tariff JSON file or a duration.
pub struct QualifiedCostPolicy { qualification: Qualification }
/// Only the installed fixed source calls this after validating and retaining its
/// typed original. No public caller data or serde path creates the capability.
pub(crate) fn qualified_cost_policy(document: &core::EnrollmentDocument,
    original: lab_core::remote::ObjectRef) -> Result<QualifiedCostPolicy, LabError> {
    Ok(QualifiedCostPolicy { qualification: Qualification { producer_profile: core::SOURCE.into(),
        document_sha256: core::digest(document)?, cost_policy_sha256: document.cost_policy_sha256.clone(),
        sender_config_sha256: document.sender_config_sha256.clone(), account_reference: document.account_reference.clone(),
        qualification_original: original } })
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Origin {
    schema_version: u32,
    generation: String,
    command: Envelope,
    document: core::EnrollmentDocument,
    qualification: Qualification,
}
// A warm applicant cannot provide the predecessor identity. The paid execution's
// actual scope supplied this enrollment, which points to the immutable signed-in-account proof.
pub(crate) fn check_same_kimi_account(a: &ArchiveStore, prior: &core::EnrollmentData, next: &core::EnrollmentData) -> Result<(), LabError> {
    let previous = original_kimi_account_proof(a, prior)?;
    let proposed = original_kimi_account_proof(a, next)?;
    crate::kimi_issuer::same_serial_account((&previous, &prior.document), (&proposed, &next.document))
}

fn original_kimi_account_proof(a: &ArchiveStore, d: &core::EnrollmentData) -> Result<Vec<u8>, LabError> {
    let raw = retained(a, &d.origin)?;
    let origin: Origin = serde_json::from_value(lab_core::decode_record_json(&raw)?).map_err(storage)?;
    let q = &origin.qualification;
    if origin.schema_version != 1 || record(&origin)? != raw || origin.generation != d.document.generation
        || origin.document != d.document || origin.command.command_type != "reserved_paid.enroll"
        || origin.command.payload.get("enrollment_sha256").and_then(serde_json::Value::as_str) != Some(&d.enrollment_id)
        || d.producer_profile != core::SOURCE || q.producer_profile != core::SOURCE
        || q.document_sha256 != core::digest(&d.document)? || q.document_sha256 != d.enrollment_id
        || q.cost_policy_sha256 != d.document.cost_policy_sha256 || q.sender_config_sha256 != d.document.sender_config_sha256
        || q.account_reference != d.document.account_reference || q.qualification_original.size_bytes == 0
        || q.qualification_original.size_bytes > ex::MAX_OBJECT_BYTES {
        return Err(invalid("warm Kimi enrollment origin differs"));
    }
    retained(a, &q.qualification_original)
}

pub enum Admission { Retained(crate::Receipt), Pending(Snapshot) }
pub struct Snapshot {
    command: Envelope,
    generation: String,
    artifacts: ArtifactStore,
    archives: ArchiveStore,
}
pub struct VerifiedCommand {
    command: Envelope,
    generation: String,
    artifacts_root: PathBuf,
    archive_root: PathBuf,
    evidence: ex::Evidence,
    qualification_expires: Option<Instant>,
}
/// Original sender custody, unavailable until the fixed provisioning sender is
/// qualified. Public caller JSON cannot reconstruct this completion capability.
pub struct OwnedObservation { observation: core::Observation }
pub(crate) fn owned_native(receipt:crate::provisioning::VerifiedProvisioningReceipt)->OwnedObservation {
    OwnedObservation { observation:receipt.into_observation() }
}

fn qualified(q: &Qualification, document: &core::EnrollmentDocument, a: &ArchiveStore) -> Result<Vec<u8>, LabError> {
    if q.producer_profile != core::SOURCE && q.producer_profile != lab_core::admin_registry::SOURCE
        && !(cfg!(feature = "activation-test-fixtures") && q.producer_profile == core::FIXTURE_SOURCE) {
        return Err(invalid("paid cost-policy producer is not enabled"));
    }
    if q.document_sha256 != core::digest(document)? || q.cost_policy_sha256 != document.cost_policy_sha256
        || q.sender_config_sha256 != document.sender_config_sha256 || q.account_reference != document.account_reference {
        return Err(invalid("paid policy qualification does not bind exact selection"));
    }
    if q.qualification_original.size_bytes == 0 || q.qualification_original.size_bytes > ex::MAX_OBJECT_BYTES {
        return Err(invalid("paid qualification original bound"));
    }
    let raw = retained(a, &q.qualification_original)?;
    match q.producer_profile.as_str() {
        core::SOURCE => if matches!(document.selection,core::Selection::KimiSessionProviderV1{..}){
            crate::kimi_issuer::verify_original(&raw,document)?;
        }else if matches!(document.selection,core::Selection::Provider{..}|core::Selection::OwnedProvider{..}|core::Selection::SessionProvider{..}){
            crate::fable_policy::verify_original(&raw,document)?;
        }else{crate::provisioning_cost::verify_original(&raw,document)?;},
        lab_core::admin_registry::SOURCE => crate::registry_policy::verify_original(&raw,document)?,
        _ => {},
    }
    Ok(raw)
}
impl Snapshot {
    pub fn verify_enrollment(self, policy: &QualifiedCostPolicy) -> Result<VerifiedCommand, LabError> {
        if self.command.command_type != "reserved_paid.enroll" { return Err(invalid("not paid enrollment")); }
        let id = self.command.payload.get("enrollment_sha256").and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid("paid enrollment reference"))?;
        let raw = self.artifacts.read(id).map_err(storage)?;
        let doc: core::EnrollmentDocument = serde_json::from_value(lab_core::decode_record_json(&raw)?).map_err(storage)?;
        if record(&doc)? != raw || doc.generation != self.generation { return Err(invalid("paid enrollment codec/generation differs")); }
        core::validate_document(&doc)?;
        let qualification_raw = qualified(&policy.qualification, &doc, &self.archives)?;
        let expires = if policy.qualification.producer_profile == core::SOURCE {
            Some(if matches!(doc.selection,core::Selection::KimiSessionProviderV1{..}){
                crate::kimi_issuer::live_deadline(&qualification_raw,&doc)?
            }else if matches!(doc.selection,core::Selection::Provider{..}|core::Selection::OwnedProvider{..}|core::Selection::SessionProvider{..}){
                crate::fable_policy::live_deadline(&qualification_raw,&doc)?
            }else{crate::provisioning_cost::live_deadline(&qualification_raw, &doc)?})
        } else if policy.qualification.producer_profile == lab_core::admin_registry::SOURCE {
            Some(crate::registry_policy::live_deadline(&qualification_raw,&doc)?)
        } else { None };
        let origin = Origin { schema_version: 1, generation: self.generation.clone(), command: self.command.clone(),
            document: doc.clone(), qualification: policy.qualification.clone() };
        let original = reference(&self.archives, &record(&origin)?)?;
        let data = core::EnrollmentData { enrollment_id: id.into(), document: doc,
            producer_profile: policy.qualification.producer_profile.clone(), origin: original,
            legacy_finality_established: false };
        let mut verified = self.verified(ex::Evidence::ReservedPaid { evidence: core::Evidence::Enroll { data } });
        verified.qualification_expires = expires;
        Ok(verified)
    }
    pub fn verify_revocation(self) -> Result<VerifiedCommand, LabError> {
        if self.command.command_type != "reserved_paid.revoke" { return Err(invalid("not paid revocation")); }
        Ok(self.verified(ex::Evidence::StateOnly))
    }
    pub fn verify_observation(self, owned: OwnedObservation) -> Result<VerifiedCommand, LabError> {
        if self.command.command_type != "reserved_paid.observe" { return Err(invalid("not paid observation")); }
        retained(&self.archives, &owned.observation.receipt)?;
        Ok(self.verified(ex::Evidence::ReservedPaid { evidence: core::Evidence::Observe { observation: owned.observation } }))
    }
    pub(crate) fn verify_image_read(self,proof:crate::provisioning::VerifiedImageRead)->Result<VerifiedCommand,LabError>{
        if self.command.command_type!="reserved_paid.image_read_admit" {return Err(invalid("not image read admission"));}
        let data=proof.into_data();retained(&self.archives,&data.original_receipt)?;
        Ok(self.verified(ex::Evidence::ReservedPaid {evidence:core::Evidence::ImageRead {data}}))
    }
    fn verified(self, evidence: ex::Evidence) -> VerifiedCommand {
        VerifiedCommand { command: self.command, generation: self.generation,
            artifacts_root: self.artifacts.root().into(), archive_root: self.archives.root().into(), evidence,
            qualification_expires: None }
    }
}
impl Store {
    pub fn reserved_paid_admission(&self, command: &Envelope) -> Result<Admission, LabError> {
        lab_core::validate_envelope(command)?;
        if !core::is_command(&command.command_type) { return Err(invalid("not reserved paid control")); }
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? { return Err(invalid("paid command identity changed")); }
            return Ok(Admission::Retained(receipt));
        }
        let info = self.info()?;
        if command.expected_head.as_ref().is_some_and(|h| h != &info.head) { return Err(invalid("paid control head changed")); }
        Ok(Admission::Pending(Snapshot { command: command.clone(), generation: info.generation,
            artifacts: self.artifacts.clone(), archives: self.private_archives.clone() }))
    }
    pub fn execute_reserved_paid(&mut self, command: VerifiedCommand) -> Result<crate::Receipt, LabError> {
        if read_info(&self.connection)?.generation != command.generation
            || self.artifacts.root() != command.artifacts_root || self.private_archives.root() != command.archive_root {
            return Err(invalid("paid capability belongs to another Store"));
        }
        if let ex::Evidence::ReservedPaid { evidence: core::Evidence::Enroll { data } } = &command.evidence {
            if let Some(window) = &data.document.fable_window {
                if self.receipt(&command.command.command_id)?.is_none() {
                    // V1 owned request keys were activation-specific. Preserve any
                    // prior reservation (including an unresolved one) for this wire.
                    let used:bool=self.connection.query_row(
                        "SELECT EXISTS(SELECT 1 FROM entities WHERE key>='reserved_paid_owned_request:' AND key<'reserved_paid_owned_request;' AND json_extract(data_json,'$.request_sha256')=?1)",
                        [&window.prepared_request_sha256], |row|row.get(0)).map_err(storage)?;
                    if used {return Err(invalid("Fable renewal request was already reserved"));}
                }
            }
            if matches!(data.document.selection, core::Selection::KimiSessionProviderV1 { .. })
                && self.receipt(&command.command.command_id)?.is_none() {
                if let Some((_, Some(previous))) = self.kimi_enrollment_anchor(&data.document)? {
                    check_same_kimi_account(&self.private_archives, &previous, data)?;
                }
            }
        }
        if let Some(expires) = command.qualification_expires {
            self.commit_start_bound(&command.command, &command.evidence, expires, None).map(|(receipt, _)| receipt)
        } else { self.execute_bound(&command.command, None, None, Some(&command.evidence)) }
    }
}
pub(crate) fn replay(command: &Envelope, reader: &impl StateReader, artifacts: &ArtifactStore,
    archives: &ArchiveStore, generation: &str, writes: &[Entity]) -> Result<lab_core::Transition, LabError> {
    let evidence = match command.command_type.as_str() {
        "reserved_paid.enroll" => {
            let entity = writes.iter().find(|e| e.kind == "reserved_paid_enrollment").ok_or_else(|| invalid("paid original enrollment missing"))?;
            let data: core::EnrollmentData = serde_json::from_value(entity.data.clone()).map_err(storage)?;
            let raw = retained(archives, &data.origin)?;
            let origin: Origin = serde_json::from_value(lab_core::decode_record_json(&raw)?).map_err(storage)?;
            if record(&origin)? != raw || origin.schema_version != 1 || origin.command != *command
                || origin.generation != generation || origin.document != data.document
                || origin.qualification.producer_profile != data.producer_profile {
                return Err(invalid("paid origin attribution differs"));
            }
            qualified(&origin.qualification, &origin.document, archives)?;
            let raw = artifacts.read(&data.enrollment_id).map_err(storage)?;
            if raw != record(&origin.document)? { return Err(invalid("paid owned document changed")); }
            Some(core::Evidence::Enroll { data })
        }
        "reserved_paid.observe" => {
            let entity = writes.iter().find(|e| e.kind == "reserved_paid_observation").ok_or_else(|| invalid("paid original observation missing"))?;
            let o: core::Observation = serde_json::from_value(entity.data.clone()).map_err(storage)?;
            retained(archives, &o.receipt)?;
            Some(core::Evidence::Observe { observation: o })
        }
        "reserved_paid.revoke" => None,
        "reserved_paid.image_read_admit" => {
            let e=writes.iter().find(|e|e.kind=="reserved_paid_image_read").ok_or_else(||invalid("image read original missing"))?;
            let data:core::ImageReadData=serde_json::from_value(e.data.clone()).map_err(storage)?;retained(archives,&data.original_receipt)?;
            Some(core::Evidence::ImageRead{data})
        }
        _ => return Err(invalid("not paid replay")),
    };
    core::decide(command, reader, evidence.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn production_policy_issuer_cannot_be_replaced_by_json_or_time() {
        let value = serde_json::json!({"schema_version":1,"profile":core::PROFILE});
        assert!(serde_json::from_value::<core::EnrollmentDocument>(value).is_err());
        let h = "a".repeat(64);
        let d = core::EnrollmentDocument { schema_version:1, profile:core::PROFILE.into(), generation:"fixture".into(),
            handoff_id:h.clone(), activation_id:h.clone(), activation_current_version:1, budget_id:"original".into(),
            released_authority_nano_usd:lab_accounting::Money::new(100).unwrap(),
            retained_spent_floor_nano_usd:lab_accounting::Total::try_from("0".to_owned()).unwrap(),
            retained_hold_floor_nano_usd:lab_accounting::Total::try_from("0".to_owned()).unwrap(),
            exposure_mapping_sha256:h.clone(), source_inventory_sha256:h.clone(), account_reference:"fixed-account".into(),
            workspace_id:Some("fixed-workspace".into()),
            sender_config_sha256:h.clone(), cost_policy_sha256:h.clone(), selection:core::Selection::Provisioning {
                operation:core::Operation::AppCreate, declaration_sha256:h }, maximum_reservation_nano_usd:lab_accounting::Money::new(1).unwrap(),
            aggregate_reservation_nano_usd:lab_accounting::Money::new(2).unwrap(), maximum_timeout_seconds:30,
            maximum_request_bytes:1024, maximum_response_bytes:Some(1024), kimi_window: None, fable_window: None, image_read_allowance:None, valid_from_unix_seconds:1, valid_until_unix_seconds:100 };
        core::validate_document(&d).unwrap();
        assert!(FixedCostPolicyVerifier.qualify(&d).is_err());
    }
}

#[cfg(all(test, feature = "activation-test-fixtures"))]
#[path = "reserved_paid_store_tests.rs"]
mod transactional_tests;

/// The new serial profile admits one reserved execution across investigations.
/// The enrolled qualification is a hash-verified private original. Historical
/// replay uses the profile and evidence that accompanied its original commit.
pub(crate) fn serial_submit_account(command:&Envelope, db:&rusqlite::Connection,
    archives:&ArchiveStore)->Result<Option<String>,LabError>{
    if command.command_type!="execution.submit" {return Ok(None)}
    let ex::Command::Submit(submit)=ex::request(command)? else {return Err(invalid("expected execution submission"))};
    let reader=super::SqlReader(db);
    let Some(scope)=core::scope_binding(&reader,&submit.scope_id)? else{return Ok(None)};
    let (_,data)=core::enrollment(&reader,&scope.enrollment_id)?;
    if !matches!(data.document.selection,core::Selection::KimiSessionProviderV1{..}) {return Ok(None)}
    let origin:Origin=serde_json::from_slice(&retained(archives,&data.origin)?).map_err(super::storage)?;
    if origin.document!=data.document {return Err(invalid("different Kimi enrollment original"))}
    let raw=retained(archives,&origin.qualification.qualification_original)?;
    let proof:serde_json::Value=serde_json::from_slice(&raw).map_err(super::storage)?;
    Ok((proof["profile"]==crate::kimi_issuer::serial::PROOF || proof["profile"]==crate::kimi_issuer::serial::ORDERED_PROOF).then_some(data.document.account_reference))
}
