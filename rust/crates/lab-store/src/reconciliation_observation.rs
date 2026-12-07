//! A fixed local inspection of retained originals, with finite private custody.
//! This cannot query a provider, send/retry an old execution, clear occupancy,
//! settle a bill, or establish that an external outcome is now known. The
//! service calling these methods must authenticate the reconciliation owner.
//! No callback, caller bytes, path, producer identity or disposition is accepted.
use crate::{request_hash, storage, Receipt, SqlReader, Store};
use lab_artifacts::{ArchiveStore, ArtifactStore, BoundPublicationV2, PublicationLimits,
    ProtectedPublicationPoolV2};
use lab_core::{reconciliation_observation as core, handoff, Entity, Envelope, LabError,
    StateReader, Transition};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub const PROFILE: &str = "retained_audit_row_observation_v1";
const SOURCE_LIMIT: u64 = 64 * 1024;
const REPORT_LIMIT: u64 = 8 * 1024;
const MANIFEST_LIMIT: u64 = 4096;
const PLAN_LIMIT: usize = 64 * 1024;
const RELEASE_SOURCE_LIMIT: u64 = 128 * 1024;
const PRIVATE_CLASS: &str = "legacy_private_archive_v1";
const INSTRUMENT: &[u8] = b"onesesh.retained_audit_row_observation.v1: exact imported audit row; private local inspection; no external resolution";
const ROW_SCHEMA: &[u8] = b"onesesh.legacy.audit.accounting.executions.complete_raw_row.v1";
const REPORT_SCHEMA: &[u8] = b"onesesh.retained_audit_row_observation.report.v1";
fn invalid(s: &str) -> LabError { LabError::Invalid(s.into()) }
fn conflict(s: &str) -> LabError { LabError::Conflict(s.into()) }
fn need(ok: bool, s: &str) -> Result<(), LabError> { if ok { Ok(()) } else { Err(invalid(s)) } }
fn record<T: Serialize>(v: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(v).map_err(storage)?)
}
fn hash(v: &[u8]) -> String { sagrada_lab::sha256(v) }
fn digest<T: Serialize>(v: &T) -> Result<String, LabError> { Ok(hash(&record(v)?)) }
fn add(a: PublicationLimits, b: PublicationLimits) -> Result<PublicationLimits, LabError> {
    Ok(PublicationLimits { maximum_payload_bytes: a.maximum_payload_bytes.checked_add(b.maximum_payload_bytes)
        .ok_or_else(|| invalid("observation byte provision overflow"))?,
        maximum_files: a.maximum_files.checked_add(b.maximum_files)
        .ok_or_else(|| invalid("observation file provision overflow"))? })
}
fn contains(a: PublicationLimits, b: PublicationLimits) -> bool {
    a.maximum_payload_bytes >= b.maximum_payload_bytes && a.maximum_files >= b.maximum_files
}
const ZERO: PublicationLimits = PublicationLimits { maximum_payload_bytes:0, maximum_files:0 };
fn allocation_key(id: &str) -> String { format!("reconciliation_observation_allocation:{id}") }
fn result_key(id: &str) -> String { format!("reconciliation_observation_record:{id}") }
fn usage_key(guard: &str) -> String { format!("reconciliation_observation_usage:{guard}") }
fn required(r: &impl StateReader, key: &str) -> Result<Entity, LabError> {
    r.entity(key)?.ok_or_else(|| invalid("finite observation retained row missing"))
}
fn created<T: Serialize>(kind: &str, id: &str, data: &T) -> Result<Entity, LabError> {
    Ok(Entity { key:format!("{kind}:{id}"), kind:kind.into(), version:1,
        data:serde_json::to_value(data).map_err(storage)? })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub observation_id: String,
    pub imported_execution_id: String,
    pub source_attempt_id: String,
    /// Exact retained owner, not proof of HTTP authentication or read authority.
    pub reconciliation_owner: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Report {
    schema_version: u32,
    profile: String,
    private_only: bool,
    original: core::OriginalBinding,
    audit_sha256: String,
    audit_declared_bytes: u64,
    finding: core::Disposition,
    external_outcome_checked: bool,
    original_resolution: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Allocation {
    schema_version: u32,
    profile: String,
    selection: Selection,
    plan: core::Plan,
    canonical_plan_sha256: String,
    guard_identity_sha256: String,
    pool: PublicationLimits,
    baseline_charged: PublicationLimits,
    maximum: PublicationLimits,
    producer_source_bytes: u64,
    instrument_source_bytes: u64,
    report: Report,
    manifest: core::Manifest,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Usage {
    generation: String,
    canonical_plan_sha256: String,
    guard_identity_sha256: String,
    pool: PublicationLimits,
    baseline_charged: PublicationLimits,
    reserved: PublicationLimits,
    allocations: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct AllocationRow { document_sha256: String, document: Allocation }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Recorded { allocation_sha256: String, manifest_sha256: String, manifest_bytes: u64,
    observation_id: String, disposition: core::Disposition, external_outcome_checked: bool }

// No public constructor, Deserialize, generic verifier callback or live effect.
pub(crate) struct VerifiedCommand {
    command: Envelope,
    allocation: Allocation,
    artifacts: ArtifactStore,
    private: ArtifactStore,
    archives: ArchiveStore,
}
impl VerifiedCommand {
    pub(crate) fn command(&self) -> &Envelope { &self.command }
    pub(crate) fn is_completion(&self) -> bool { self.command.command_type == core::RECORD_COMMAND }
    pub(crate) fn check_store(&self, store: &Store) -> Result<(), LabError> {
        need(store.info()?.generation == self.allocation.plan.authority_generation
            && store.private_archives.root_identity().map_err(storage)? == self.archives.root_identity().map_err(storage)?,
            "observation proof belongs to another Store")?;
        let status = store.canonical_storage_status()?;
        root_matches(&self.allocation, &status)?;
        need(load(&store.private_archives,&digest(&self.allocation)?)?==self.allocation,
            "observation retained allocation changed")?;
        verify_releases(&store.private_archives,&self.allocation,self.command.command_type==core::RESERVE_COMMAND)?;
        if self.is_completion() { verify_outputs(&store.private_archives,&self.allocation)?; }
        Ok(())
    }
    pub(crate) fn transition(&self, c: &Envelope, r: &impl StateReader, generation: &str)
        -> Result<Transition, LabError> {
        need(request_hash(c)? == request_hash(&self.command)? && generation == self.allocation.plan.authority_generation,
            "observation proof command differs")?;
        let current = crate::canonical_storage::status(&self.artifacts, &self.private, &self.archives, generation)?;
        root_matches(&self.allocation, &current)?;
        if c.command_type == core::RESERVE_COMMAND && r.entity(&usage_key(&self.allocation.guard_identity_sha256))?.is_none() {
            need(self.allocation.baseline_charged == current.legacy_private.old_collection_charged,
                "observation initial pool charge changed")?;
        }
        decide(c, r, &self.allocation)
    }
}

fn selected(r: &impl StateReader, s: &Selection, generation: &str)
    -> Result<(handoff::HandoffData, handoff::ImportedObligationData), LabError> {
    lab_core::validate_id(&s.observation_id)?;
    lab_core::validate_digest(&s.imported_execution_id)?;
    let (_, h) = handoff::current(r)?.ok_or_else(|| invalid("observation opening absent"))?;
    let e = required(r, &format!("imported_obligation:{}",s.imported_execution_id))?;
    let original: handoff::ImportedObligationData = serde_json::from_value(e.data).map_err(storage)?;
    need(e.version == 1 && original.imported_id == s.imported_execution_id
        && original.handoff_id == h.handoff_id && h.imported_execution_ids.contains(&s.imported_execution_id)
        && h.document.target_generation == generation && original.reconciliation_owner == s.reconciliation_owner
        && h.document.reconciliation_owner == s.reconciliation_owner,
        "observation original membership or retained owner differs")?;
    need(original.source.attempts.iter().filter(|a|a.source_attempt_id==s.source_attempt_id).count()==1,
        "observation selected original attempt missing or ambiguous")?;
    Ok((h, original))
}
fn original_binding(h: &handoff::HandoffData, o: &handoff::ImportedObligationData, s: &Selection)
    -> Result<core::OriginalBinding, LabError> {
    let a = o.source.attempts.iter().find(|a|a.source_attempt_id==s.source_attempt_id)
        .ok_or_else(||invalid("observation original attempt absent"))?;
    Ok(core::OriginalBinding { handoff_id:h.handoff_id.clone(), imported_execution_id:o.imported_id.clone(),
        source_execution_id:o.source.source_execution_id.clone(), source_attempt_id:s.source_attempt_id.clone(),
        imported_obligation_sha256:digest(o)?, source_rows_sha256:o.source.source_rows_sha256.clone(),
        artifact_inventory_sha256:o.source.artifact_references_sha256.clone(),
        receipt_inventory_sha256:a.receipt_inventory_sha256.clone(), source_attempt_sha256:digest(a)? })
}
fn plan(h: &handoff::HandoffData, o: &handoff::ImportedObligationData, s: &Selection) -> Result<core::Plan,LabError> {
    Ok(core::Plan { schema_version:1, profile:core::PLAN_PROFILE.into(), visibility:core::Visibility::PrivateOnly,
        authority_generation:h.document.target_generation.clone(), observation_id:s.observation_id.clone(),
        original:original_binding(h,o,s)?,
        producer_release_sha256:hash(include_bytes!("reconciliation_observation.rs")),
        instrument_release_sha256:hash(include_bytes!("handoff.rs")), instrument_contract_sha256:hash(INSTRUMENT),
        roles:vec![core::RoleBound { role:core::PrivateRole::InstrumentReport, representation:core::Representation::InstrumentProjection,
            content_schema_sha256:hash(REPORT_SCHEMA), maximum_bytes:REPORT_LIMIT },
            core::RoleBound { role:core::PrivateRole::SourceRecord, representation:core::Representation::ExactOriginal,
                content_schema_sha256:hash(ROW_SCHEMA), maximum_bytes:SOURCE_LIMIT }], maximum_manifest_bytes:MANIFEST_LIMIT })
}
fn verify_releases(archives:&ArchiveStore,a:&Allocation,fresh:bool)->Result<(),LabError>{
    for (sha,size,current) in [(&a.plan.producer_release_sha256,a.producer_source_bytes,
        include_bytes!("reconciliation_observation.rs").as_slice()),
        (&a.plan.instrument_release_sha256,a.instrument_source_bytes,include_bytes!("handoff.rs").as_slice())] {
        verify_release(archives,sha,size,current,fresh)?;
    }
    Ok(())
}
fn verify_release(archives:&ArchiveStore,sha:&str,size:u64,current:&[u8],fresh:bool)->Result<(),LabError>{
    need(size>0 && size<=RELEASE_SOURCE_LIMIT,"observation release source byte bound")?;
    let bytes=archives.read(sha).map_err(storage)?;
    need(bytes.len() as u64==size,"observation retained release source differs")?;
    if fresh {need(sha==hash(current) && bytes==current,"fresh observation requires the current fixed release")?;}
    Ok(())
}
fn inspected(archives: &ArchiveStore, h: &handoff::HandoffData, o: &handoff::ImportedObligationData, s: &Selection)
    -> Result<(Report, Option<Vec<u8>>),LabError> {
    let declared=h.private_objects.iter().find(|p|p.sha256==h.document.source_audit_sha256)
        .ok_or_else(||invalid("observation audit custody reference absent"))?;
    let (finding, body) = match archives.read(&h.document.source_audit_sha256) {
        Ok(bytes) if bytes.len() as u64 == declared.bytes => {
            match crate::handoff::selected_retained_audit_row(&bytes,o,&s.source_attempt_id) {
                Ok(row) if row.len() as u64 > SOURCE_LIMIT => (core::Disposition::Oversized {
                    role:core::PrivateRole::SourceRecord, observed_at_least_bytes:row.len() as u64 },None),
                Ok(row) => (core::Disposition::Observed {},Some(row)),
                Err(_) => (core::Disposition::Uncertain { reason:core::UncertainReason::AttributionUnresolved },None),
            }
        }
        Err(lab_artifacts::Error::Missing) => (core::Disposition::Unavailable {
            role:core::PrivateRole::SourceRecord, reason:core::UnavailableReason::NotPresent },None),
        Err(lab_artifacts::Error::InsecureObject | lab_artifacts::Error::InsecureRoot) => (core::Disposition::Unavailable {
            role:core::PrivateRole::SourceRecord, reason:core::UnavailableReason::AccessRefused },None),
        Err(lab_artifacts::Error::ReadFailed) => (core::Disposition::Uncertain { reason:core::UncertainReason::ReadInterrupted },None),
        _ => (core::Disposition::Uncertain { reason:core::UncertainReason::AttributionUnresolved },None),
    };
    Ok((Report { schema_version:1, profile:PROFILE.into(), private_only:true, original:original_binding(h,o,s)?,
        audit_sha256:h.document.source_audit_sha256.clone(), audit_declared_bytes:declared.bytes,
        finding, external_outcome_checked:false, original_resolution:"unchanged".into() },body))
}
fn build_manifest(p:&core::Plan, report:&Report, source:Option<&[u8]>) -> Result<core::Manifest,LabError> {
    let raw=record(report)?;
    need(raw.len() as u64 <= REPORT_LIMIT,"observation report bound exceeded")?;
    let mut objects=vec![core::CompleteObject { role:core::PrivateRole::InstrumentReport, sha256:hash(&raw),size_bytes:raw.len() as u64 }];
    if let Some(bytes)=source { objects.push(core::CompleteObject { role:core::PrivateRole::SourceRecord,
        sha256:hash(bytes),size_bytes:bytes.len() as u64 }); }
    Ok(core::Manifest { schema_version:1,profile:core::MANIFEST_PROFILE.into(),visibility:core::Visibility::PrivateOnly,
        authority_generation:p.authority_generation.clone(),observation_id:p.observation_id.clone(),plan_sha256:digest(p)?,
        disposition:report.finding.clone(),objects })
}
fn validate(a:&Allocation,r:&impl StateReader) -> Result<(),LabError> {
    let (h,o)=selected(r,&a.selection,&a.plan.authority_generation)?;
    let mut expected_plan=plan(&h,&o,&a.selection)?;
    // Compatible replay preserves exact historical release originals. Only the
    // fresh opaque admission requires the currently compiled source identities.
    // Every other v1 contract field and semantic join remains exact.
    expected_plan.producer_release_sha256=a.plan.producer_release_sha256.clone();
    expected_plan.instrument_release_sha256=a.plan.instrument_release_sha256.clone();
    need(a.schema_version==1 && a.profile==PROFILE && a.plan==expected_plan
        && (1..=RELEASE_SOURCE_LIMIT).contains(&a.producer_source_bytes)
        && (1..=RELEASE_SOURCE_LIMIT).contains(&a.instrument_source_bytes),"observation fixed instrument differs")?;
    let provision=core::validate_plan(&a.plan,&o)?;
    // One explicitly finite extra largest-object publication covers one intact
    // precharge whose file publication was lost. Never refund or reset charges.
    let expected=add(PublicationLimits {maximum_payload_bytes:provision.maximum_charged_payload_bytes,
        maximum_files:provision.maximum_charged_files},PublicationLimits {maximum_payload_bytes:2*SOURCE_LIMIT,maximum_files:2})?;
    need(a.maximum==expected && contains(a.pool,add(a.baseline_charged,a.maximum)?),"observation finite provision differs")?;
    let declared=h.private_objects.iter().find(|v|v.sha256==h.document.source_audit_sha256)
        .ok_or_else(||invalid("observation retained audit identity missing"))?;
    need(a.report.schema_version==1 && a.report.profile==PROFILE && a.report.private_only
        && a.report.original==a.plan.original && a.report.audit_sha256==h.document.source_audit_sha256
        && a.report.audit_declared_bytes==declared.bytes && !a.report.external_outcome_checked
        && a.report.original_resolution=="unchanged" && a.report.finding==a.manifest.disposition,
        "observation report does not bind retained original")?;
    core::manifest_bytes(&a.plan,&o,&a.manifest)?;
    let report=record(&a.report)?;
    let report_object=core::CompleteObject {role:core::PrivateRole::InstrumentReport,sha256:hash(&report),size_bytes:report.len() as u64};
    need(a.manifest.objects.first()==Some(&report_object),"observation report original differs")?;
    match &a.report.finding {
        core::Disposition::Observed {} => need(a.manifest.objects.len()==2
            && a.manifest.objects[1].role==core::PrivateRole::SourceRecord
            && a.manifest.objects[1].sha256==o.source.source_rows_sha256,"observation source original differs")?,
        core::Disposition::Unavailable {role:core::PrivateRole::SourceRecord,reason:core::UnavailableReason::NotPresent | core::UnavailableReason::AccessRefused}
        | core::Disposition::Oversized {role:core::PrivateRole::SourceRecord,..}
        | core::Disposition::Uncertain {reason:core::UncertainReason::ReadInterrupted | core::UncertainReason::AttributionUnresolved} =>
            need(a.manifest.objects.len()==1,"failed source inspection accepted a source object")?,
        _=>return Err(invalid("unsupported fixed retained-source finding")),
    }
    need(record(a)?.len()<=PLAN_LIMIT,"observation allocation byte bound")
}
fn root_matches(a:&Allocation,s:&crate::canonical_storage::CanonicalStorageStatusV1)->Result<(),LabError>{
    need(a.canonical_plan_sha256==s.plan_sha256 && a.guard_identity_sha256==s.legacy_private.stable_identity_sha256
        && a.pool==s.legacy_private.plan.old_collection_growth
        && contains(s.legacy_private.old_collection_charged,a.baseline_charged),"observation canonical root binding differs")
}
fn load(archives:&ArchiveStore,sha:&str)->Result<Allocation,LabError>{
    let bytes=archives.read(sha).map_err(storage)?;
    need(bytes.len()<=PLAN_LIMIT,"observation allocation byte bound")?;
    let a:Allocation=serde_json::from_value(lab_core::decode_record_json(&bytes)?).map_err(storage)?;
    need(record(&a)?==bytes,"observation allocation encoding differs")?; Ok(a)
}
fn from_row(r:&impl StateReader,id:&str,archives:&ArchiveStore)->Result<(String,Allocation),LabError>{
    let e=required(r,&allocation_key(id))?;
    let row:AllocationRow=serde_json::from_value(e.data).map_err(storage)?;
    need(e.version==1 && row.document.selection.observation_id==id
        && row.document_sha256==digest(&row.document)? && load(archives,&row.document_sha256)?==row.document,
        "observation committed allocation differs")?;
    validate(&row.document,r)?;verify_releases(archives,&row.document,false)?; Ok((row.document_sha256,row.document))
}
fn references(a:&Allocation)->Result<BTreeMap<String,u64>,LabError>{
    let mut refs=preparation_references(a)?;
    for o in &a.manifest.objects { refs.insert(o.sha256.clone(),o.size_bytes); }
    let bytes=record(&a.manifest)?; refs.insert(hash(&bytes),bytes.len() as u64); Ok(refs)
}
fn preparation_references(a:&Allocation)->Result<BTreeMap<String,u64>,LabError>{
    Ok(BTreeMap::from([(digest(a)?,record(a)?.len() as u64),
        (a.plan.producer_release_sha256.clone(),a.producer_source_bytes),
        (a.plan.instrument_release_sha256.clone(),a.instrument_source_bytes)]))
}
fn classification(r:&impl StateReader, refs:&BTreeMap<String,u64>)->Result<Vec<Entity>,LabError>{
    let mut writes=vec![];
    for (sha,size) in refs {
        let row=created("private_archive",sha,&handoff::PrivateArchiveData {sha256:sha.clone(),bytes:*size,classification:PRIVATE_CLASS.into()})?;
        match r.entity(&row.key)? { Some(existing)=>need(existing==row,"observation private classification differs")?,None=>writes.push(row) }
    }
    Ok(writes)
}
fn keys(a:&Allocation,completed:bool)->Result<BTreeSet<String>,LabError>{
    let mut keys=BTreeSet::from([handoff::CURRENT_KEY.into(),format!("authority_handoff:{}",a.plan.original.handoff_id),
        format!("imported_obligation:{}",a.selection.imported_execution_id),allocation_key(&a.selection.observation_id)]);
    if completed { keys.insert(result_key(&a.selection.observation_id));
        keys.extend(references(a)?.keys().map(|h|format!("private_archive:{h}")));
    } else { keys.insert(usage_key(&a.guard_identity_sha256));
        keys.extend(preparation_references(a)?.keys().map(|h|format!("private_archive:{h}"))); }
    Ok(keys)
}
fn decide(c:&Envelope,r:&impl StateReader,a:&Allocation)->Result<Transition,LabError>{
    lab_core::validate_envelope(c)?; validate(a,r)?;
    let q=core::request(c)?;let complete=c.command_type==core::RECORD_COMMAND;
    need(q.observation_id==a.selection.observation_id && q.document_sha256==if complete {digest(&a.manifest)?} else {digest(a)?},
        "observation command identity differs")?;
    need(c.preconditions.keys().cloned().collect::<BTreeSet<_>>()==keys(a,complete)?,"observation exact preconditions differ")?;
    for (key,version) in &c.preconditions { if r.entity(key)?.map_or(0,|e|e.version)!=*version {
        return Err(conflict("observation precondition changed")); } }
    if complete {
        let allocation=required(r,&allocation_key(&q.observation_id))?;
        need(allocation.version==1 && serde_json::from_value::<AllocationRow>(allocation.data).map_err(storage)?
            ==AllocationRow {document_sha256:digest(a)?,document:a.clone()},"observation allocation was not committed")?;
        need(r.entity(&result_key(&q.observation_id))?.is_none(),"observation already recorded")?;
        let raw=record(&a.manifest)?;
        let result=Recorded {allocation_sha256:digest(a)?,manifest_sha256:hash(&raw),manifest_bytes:raw.len() as u64,
            observation_id:q.observation_id.clone(),disposition:a.manifest.disposition.clone(),external_outcome_checked:false};
        let mut writes=classification(r,&references(a)?)?;
        writes.push(created("reconciliation_observation_record",&q.observation_id,&result)?);
        Ok(Transition {writes,outcome:json!({"observation_id":q.observation_id,"manifest_sha256":result.manifest_sha256,
            "disposition":result.disposition,"recorded":true,"private_only":true,"external_outcome_checked":false,
            "original_changed":false,"funds_changed":false,"dispatch_authorized":false})})
    } else {
        need(r.entity(&allocation_key(&q.observation_id))?.is_none(),"observation identity already allocated")?;
        let key=usage_key(&a.guard_identity_sha256);let old=r.entity(&key)?;
        let mut usage=match &old {Some(e)=>serde_json::from_value::<Usage>(e.data.clone()).map_err(storage)?,
            None=>Usage {generation:a.plan.authority_generation.clone(),canonical_plan_sha256:a.canonical_plan_sha256.clone(),
                guard_identity_sha256:a.guard_identity_sha256.clone(),pool:a.pool,baseline_charged:a.baseline_charged,reserved:ZERO,allocations:0}};
        need(usage.generation==a.plan.authority_generation && usage.canonical_plan_sha256==a.canonical_plan_sha256
            && usage.guard_identity_sha256==a.guard_identity_sha256 && usage.pool==a.pool && usage.baseline_charged==a.baseline_charged,
            "observation cumulative provision changed")?;
        usage.reserved=add(usage.reserved,a.maximum)?;
        usage.allocations=usage.allocations.checked_add(1).ok_or_else(||invalid("observation allocation count overflow"))?;
        need(contains(usage.pool,add(usage.baseline_charged,usage.reserved)?),"observation OldCollection pool exhausted")?;
        let mut writes=classification(r,&preparation_references(a)?)?;
        writes.push(created("reconciliation_observation_allocation",&q.observation_id,&AllocationRow {document_sha256:digest(a)?,document:a.clone()})?);
        let mut row=created("reconciliation_observation_usage",&a.guard_identity_sha256,&usage)?;
        row.version=old.map_or(Ok(1),|e|e.version.checked_add(1).ok_or_else(||invalid("observation usage version overflow")))?;
        writes.push(row);
        Ok(Transition {writes,outcome:json!({"observation_id":q.observation_id,"document_sha256":q.document_sha256,
            "reserved":a.maximum,"storage_only":true,"original_changed":false,"funds_changed":false,
            "physical_capacity_qualified":false,"dispatch_authorized":false})})
    }
}

impl Store {
    fn observation_retained_command(&self,id:&str,kind:&str,observation:&str)->Result<Option<(Envelope,Receipt)>,LabError>{
        lab_core::validate_id(id)?;lab_core::validate_id(observation)?;
        let Some(receipt)=self.receipt(id)? else {return Ok(None)};
        let raw:String=self.connection.query_row("SELECT event_json FROM events WHERE command_id=?1 AND sequence=?2 AND length(event_json)<=1048576",
            rusqlite::params![id,crate::integer(receipt.sequence)?],|r|r.get(0)).map_err(storage)?;
        let event:crate::Event=serde_json::from_value(lab_core::decode_record_json(raw.as_bytes())?).map_err(storage)?;
        need(event.command.command_id==id && event.command.command_type==kind && event.sequence==receipt.sequence
            && event.request_hash==receipt.request_hash && request_hash(&event.command)?==receipt.request_hash
            && crate::event_hash(raw.as_bytes())==receipt.head,"observation command ID belongs to different work")?;
        need(core::request(&event.command)?.observation_id==observation,"observation command selection changed")?;
        Ok(Some((event.command,receipt)))
    }
    /// Authenticated owner service entry. Local bounded reads only; freezes the
    /// finding and reserves finite private storage before output publication.
    pub fn reserve_reconciliation_observation(&mut self,command_id:&str,selection:&Selection)->Result<Receipt,LabError>{
        if let Some((c,receipt))=self.observation_retained_command(command_id,core::RESERVE_COMMAND,&selection.observation_id)? {
            let a=load(&self.private_archives,&core::request(&c)?.document_sha256)?;
            need(a.selection==*selection,"observation selector changed under retained command")?;return Ok(receipt);
        }
        need(!self.operating_mode.is_administrative(),"administrative runtime excludes new observation work")?;
        let generation=self.info()?.generation;let status=self.canonical_storage_status()?;
        let r=SqlReader(&self.connection);let (h,o)=selected(&r,selection,&generation)?;
        need(self.entity(&allocation_key(&selection.observation_id))?.is_none(),"observation ID already allocated")?;
        let p=plan(&h,&o,selection)?;let provision=core::validate_plan(&p,&o)?;
        let (report,body)=inspected(&self.private_archives,&h,&o,selection)?;
        let manifest=build_manifest(&p,&report,body.as_deref())?;
        let prior=self.entity(&usage_key(&status.legacy_private.stable_identity_sha256))?;
        let baseline=match prior {Some(e)=>serde_json::from_value::<Usage>(e.data).map_err(storage)?.baseline_charged,
            None=>status.legacy_private.old_collection_charged};
        let a=Allocation {schema_version:1,profile:PROFILE.into(),selection:selection.clone(),plan:p,
            canonical_plan_sha256:status.plan_sha256,guard_identity_sha256:status.legacy_private.stable_identity_sha256,
            pool:status.legacy_private.plan.old_collection_growth,baseline_charged:baseline,
            maximum:add(PublicationLimits {maximum_payload_bytes:provision.maximum_charged_payload_bytes,
                maximum_files:provision.maximum_charged_files},PublicationLimits {maximum_payload_bytes:2*SOURCE_LIMIT,maximum_files:2})?,
            producer_source_bytes:include_bytes!("reconciliation_observation.rs").len() as u64,
            instrument_source_bytes:include_bytes!("handoff.rs").len() as u64,
            report,manifest};
        let verified=self.observation_proof(command_id,core::RESERVE_COMMAND,a)?;
        decide(verified.command(),&SqlReader(&self.connection),&verified.allocation)?;
        // These are separately bounded Preparation objects, not charged against
        // the original-result reserve or a promise of future historical closure.
        self.private_archives.put(include_bytes!("reconciliation_observation.rs")).map_err(storage)?;
        self.private_archives.put(include_bytes!("handoff.rs")).map_err(storage)?;
        self.private_archives.put(&record(&verified.allocation)?).map_err(storage)?;
        self.commit_reconciliation_observation(&verified)
    }
    fn observation_proof(&self,id:&str,kind:&str,a:Allocation)->Result<VerifiedCommand,LabError>{
        let complete=kind==core::RECORD_COMMAND;
        let preconditions=keys(&a,complete)?.into_iter().map(|k|self.entity(&k).map(|e|(k,e.map_or(0,|e|e.version))))
            .collect::<Result<BTreeMap<_,_>,_>>()?;
        let command=Envelope {schema_version:2,command_id:id.into(),expected_head:None,preconditions,command_type:kind.into(),
            payload:json!({"observation_id":a.selection.observation_id,"document_sha256":if complete {digest(&a.manifest)?}else{digest(&a)?}})};
        lab_core::validate_envelope(&command)?;
        Ok(VerifiedCommand {command,allocation:a,artifacts:self.artifacts.clone(),private:self.private_artifacts.clone(),archives:self.private_archives.clone()})
    }
    /// Finish the same frozen local observation after restart. It never reinspects
    /// to produce a new disposition, and missing source bytes remain a custody
    /// failure with the allocation intact. Identical publications deduplicate.
    pub fn record_reconciliation_observation(&mut self,command_id:&str,observation_id:&str)->Result<Receipt,LabError>{
        if let Some((_,receipt))=self.observation_retained_command(command_id,core::RECORD_COMMAND,observation_id)? {
            let (_,a)=from_row(&SqlReader(&self.connection),observation_id,&self.private_archives)?;
            verify_outputs(&self.private_archives,&a)?;return Ok(receipt);
        }
        need(!self.operating_mode.is_administrative(),"administrative runtime excludes new observation work")?;
        let (_,a)=from_row(&SqlReader(&self.connection),observation_id,&self.private_archives)?;
        root_matches(&a,&self.canonical_storage_status()?)?;
        let verified=self.observation_proof(command_id,core::RECORD_COMMAND,a)?;
        decide(verified.command(),&SqlReader(&self.connection),&verified.allocation)?;
        let binding=binding(&self.private_archives,&verified.allocation)?;
        let a=&verified.allocation;
        // Regenerate only the selected immutable raw row if the frozen manifest
        // accepted it. Failed findings never become a fresh source inspection.
        if a.manifest.objects.iter().any(|o|o.role==core::PrivateRole::SourceRecord) {
            let expected=a.manifest.objects.iter().find(|o|o.role==core::PrivateRole::SourceRecord).expect("selected");
            let row=match self.private_archives.read(&expected.sha256) {
                Ok(retained)=>retained,
                Err(lab_artifacts::Error::Missing)=>{
                    let (h,o)=selected(&SqlReader(&self.connection),&a.selection,&a.plan.authority_generation)?;
                    let bytes=self.private_archives.read(&h.document.source_audit_sha256).map_err(storage)?;
                    crate::handoff::selected_retained_audit_row(&bytes,&o,&a.selection.source_attempt_id)?
                }
                Err(e)=>return Err(storage(e)),
            };
            need(hash(&row)==expected.sha256 && row.len() as u64==expected.size_bytes,"frozen observation source differs")?;
            self.private_archives.put_bound_v2(&row,&binding).map_err(storage)?;
        }
        self.private_archives.put_bound_v2(&record(&a.report)?,&binding).map_err(storage)?;
        self.private_archives.put_bound_v2(&record(&a.manifest)?,&binding).map_err(storage)?;
        verify_outputs(&self.private_archives,a)?;
        self.commit_reconciliation_observation(&verified)
    }
}
fn binding(archives:&ArchiveStore,a:&Allocation)->Result<BoundPublicationV2,LabError>{
    let status=archives.partitioned_publication_status().map_err(storage)?;
    need(status.stable_identity_sha256==a.guard_identity_sha256,"observation protected root changed")?;
    archives.bind_protected_publication_v2(ProtectedPublicationPoolV2::OldCollection,
        &digest(&("finite_observation_publication_v1",a))?,a.maximum).map_err(storage)
}
fn verify_outputs(archives:&ArchiveStore,a:&Allocation)->Result<(),LabError>{
    for (sha,size) in references(a)? {need(archives.read(&sha).map_err(storage)?.len() as u64==size,"observation private bytes differ")?;}
    Ok(())
}
pub(crate) fn replay(c:&Envelope,r:&impl StateReader,artifacts:&ArtifactStore,private:&ArtifactStore,
    archives:&ArchiveStore,generation:&str,
    sealed: Option<&crate::canonical_storage::SealedStorage>)->Result<Transition,LabError>{
    let q=core::request(c)?;
    let a=if c.command_type==core::RESERVE_COMMAND {load(archives,&q.document_sha256)?}
        else {from_row(r,&q.observation_id,archives)?.1};
    need(a.plan.authority_generation==generation,"observation replay generation differs")?;
    verify_releases(archives,&a,false)?;
    root_matches(&a,&crate::canonical_storage::replay_status(artifacts,private,archives,generation,&a.canonical_plan_sha256, sealed)?)?;
    if c.command_type==core::RECORD_COMMAND {verify_outputs(archives,&a)?;}
    decide(c,r,&a)
}

#[cfg(test)]
mod release_tests {
    use super::*;
    #[test]
    fn retained_release_verifier_preserves_old_pins_but_fresh_admission_requires_current_bytes(){
        let temp=tempfile::tempdir().unwrap();let archives=ArchiveStore::create(&temp.path().join("private")).unwrap();
        let old=b"explicit inert old release source bytes";let current=b"explicit inert compatible newer release source bytes";
        let retained=archives.put(old).unwrap();
        verify_release(&archives,&retained.sha256,old.len() as u64,old,true).unwrap();
        verify_release(&archives,&retained.sha256,old.len() as u64,current,false).unwrap();
        assert!(verify_release(&archives,&retained.sha256,old.len() as u64,current,true).is_err());
        assert!(verify_release(&archives,&retained.sha256,old.len() as u64+1,current,false).is_err());
        std::fs::write(archives.root().join(&retained.sha256),b"changed").unwrap();
        assert!(verify_release(&archives,&retained.sha256,old.len() as u64,current,false).is_err());
    }
}
